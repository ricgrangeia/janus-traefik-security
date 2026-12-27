package traefik

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"slices"
	"strings"

	"github.com/janus-project/janus/domain"
)

const (
	limitPrefix = "janus-limit-"
	allowPrefix = "janus-allow-"

	trapService = "janus-trap"

	// noBots is both the middleware that refuses everyone and a service that is never reached.
	noBots = "janus-no-bots"

	// maxPriority is the highest priority Traefik accepts from users on any platform.
	maxPriority = math.MaxInt32 - 1000
)

// rateLimit is requests per second and visitor, with the burst a page load needs.
type rateLimit struct {
	Average int `json:"average"`
	Burst   int `json:"burst"`
}

var rateLimits = map[domain.RateLevel]rateLimit{
	domain.RateNormal:  {Average: 50, Burst: 100},
	domain.RateRelaxed: {Average: 100, Burst: 300},
}

// SiteRules is the Traefik dynamic configuration that enforces the options of the sites. Each
// router of a site with rules gets a copy that wins over it, so its own configuration is not
// touched. It is written as JSON, which is valid YAML and can be read back.
type SiteRules struct {
	Routers     map[string]siteRouter     `json:"routers,omitempty"`
	Middlewares map[string]siteMiddleware `json:"middlewares,omitempty"`
	Services    map[string]siteService    `json:"services,omitempty"`
}

type siteRouter struct {
	Rule          string          `json:"rule"`
	RuleSyntax    string          `json:"ruleSyntax,omitempty"`
	Priority      int64           `json:"priority"`
	EntryPoints   []string        `json:"entryPoints"`
	Middlewares   []string        `json:"middlewares"`
	Service       string          `json:"service"`
	TLS           *TLSDTO         `json:"tls,omitempty"`
	Observability json.RawMessage `json:"observability,omitempty"`
}

type siteService struct {
	LoadBalancer struct {
		Servers []siteServer `json:"servers"`
	} `json:"loadBalancer"`
}

type siteServer struct {
	URL string `json:"url"`
}

type siteMiddleware struct {
	RateLimit   *rateLimit   `json:"rateLimit,omitempty"`
	IPAllowList *ipAllowList `json:"ipAllowList,omitempty"`
}

type ipAllowList struct {
	SourceRange []string `json:"sourceRange"`
}

// Encode returns the file content.
func (s SiteRules) Encode() ([]byte, error) {
	if len(s.Routers) == 0 {
		return []byte("{}\n"), nil // Traefik rejects an empty "http" section
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	err := enc.Encode(map[string]SiteRules{"http": s})
	return buf.Bytes(), err
}

// DecodeSiteRules reads back what Encode wrote.
func DecodeSiteRules(data []byte) (SiteRules, error) {
	var file struct {
		HTTP SiteRules `json:"http"`
	}
	err := json.Unmarshal(data, &file)
	return file.HTTP, err
}

// BuildSiteRules computes the rules for the routers Traefik has now. trapURL is where Traefik
// finds the trap; empty = no traps.
func BuildSiteRules(raw *RawDataDTO, entryPoints []EntryPointDTO, options domain.SiteOptionsByKey, trapURL string) SiteRules {
	rules := SiteRules{Routers: map[string]siteRouter{}, Middlewares: map[string]siteMiddleware{}, Services: map[string]siteService{}}
	for _, site := range domain.GroupSites(mapRouters(raw)) {
		o := options.For(site.Keys)
		hasTrap := o.TrapPath != "" && trapURL != ""
		if !o.HasRules() && !hasTrap && len(o.BlockBots) == 0 {
			continue
		}
		for _, r := range site.Routers {
			dto := raw.Routers[r.Name]
			if r.IsRedirect || !canBeCopied(dto) {
				continue
			}
			if hasTrap {
				rules.addTrap(r.Name, dto, o, trapURL)
			}
			if len(o.BlockBots) > 0 {
				rules.addBotBlock(r.Name, dto, o.BlockBots)
			}
			if !o.HasRules() {
				continue
			}
			rules.add(domain.SiteCopyName(r.Name), siteRouter{
				Rule:          dto.Rule,
				RuleSyntax:    copiedSyntax(dto.RuleSyntax),
				Priority:      dto.Priority + 1,
				EntryPoints:   dto.EntryPoints,
				Middlewares:   ownMiddlewares(dto, entryPoints),
				Service:       qualified(dto.Service, r.Name),
				TLS:           dto.TLS,
				Observability: dto.Observability,
			}, o)
		}
	}
	return rules
}

// KeepMissing carries over from previous the copies whose application is stopped, so that its
// rules are already in place when it starts again. A router that is gone while its service is
// still there was changed on purpose, and its old copy must not outlive it. It returns the
// original names of the copies it kept; expired says which ones were gone for too long.
func (s SiteRules) KeepMissing(previous SiteRules, raw *RawDataDTO, options domain.SiteOptionsByKey, expired func(router string) bool) []string {
	var kept []string
	for name, r := range previous.Routers {
		original, isCopy := domain.OriginalRouter(name + "@file")
		if !isCopy {
			continue
		}
		_, routerExists := raw.Routers[original]
		_, serviceExists := raw.Services[r.Service]
		o := options.For(domain.SiteKeys(original, r.Rule))
		if routerExists || serviceExists || !o.HasRules() {
			continue
		}
		kept = append(kept, original)
		if expired(original) {
			continue
		}
		r.Middlewares = slices.DeleteFunc(slices.Clone(r.Middlewares), isManaged)
		s.add(name, r, o)
	}
	return kept
}

// add stores a copy with the middlewares of o ahead of its own.
func (s SiteRules) add(name string, r siteRouter, o domain.SiteOptions) {
	managed := managedFor(o)
	for name, mw := range managed {
		s.Middlewares[name] = mw
	}
	r.Middlewares = append(ManagedNames(o), r.Middlewares...)
	s.Routers[name] = r
}

// addTrap sends the trap path of router to Janus and nothing else, one point above the copy of
// the router. It leaves out the middlewares of the application, which may change the path or
// ask for a login, and always has a limit, to protect Janus.
func (s SiteRules) addTrap(router string, dto RouterDTO, o domain.SiteOptions, trapURL string) {
	if o.RateLimit == domain.RateOff {
		o.RateLimit = domain.RateNormal
	}
	s.add(domain.TrapRouterName(router), siteRouter{
		Rule:        "(" + dto.Rule + ") && " + trapMatcher(o.TrapPath),
		RuleSyntax:  copiedSyntax(dto.RuleSyntax),
		Priority:    dto.Priority + 2,
		EntryPoints: dto.EntryPoints,
		Service:     trapService,
		TLS:         dto.TLS,
	}, o)
	var service siteService
	service.LoadBalancer.Servers = []siteServer{{URL: trapURL}}
	s.Services[trapService] = service
}

func trapMatcher(path string) string {
	return "(Path(`" + strings.TrimSuffix(path, "/") + "`) || PathPrefix(`" + path + "`))"
}

// TrapInForce reports whether Traefik accepted the trap of router at path.
func TrapInForce(raw *RawDataDTO, router, path string) bool {
	r, ok := raw.Routers[domain.TrapRouterName(router)+"@file"]
	return ok && r.Status != "disabled" && strings.HasSuffix(r.Rule, trapMatcher(path))
}

// addBotBlock refuses the AI bots of kinds on router, above its copy and its trap. Traefik
// answers by itself, so it goes on while Janus is down.
func (s SiteRules) addBotBlock(router string, dto RouterDTO, kinds []domain.AIBotKind) {
	s.Routers[domain.AIBotRouterName(router)] = siteRouter{
		Rule:        "(" + dto.Rule + ") && " + botMatcher(dto.RuleSyntax, kinds),
		RuleSyntax:  copiedSyntax(dto.RuleSyntax),
		Priority:    dto.Priority + 3,
		EntryPoints: dto.EntryPoints,
		Middlewares: []string{noBots},
		Service:     noBots,
		TLS:         dto.TLS,
	}
	s.Middlewares[noBots] = siteMiddleware{IPAllowList: &ipAllowList{SourceRange: []string{"255.255.255.255/32"}}}
	var service siteService
	service.LoadBalancer.Servers = []siteServer{{URL: "http://127.0.0.1:9"}}
	s.Services[noBots] = service
}

// botMatcher selects the user agents domain.DetectAIBot finds. The bots can still read
// robots.txt, where the site may tell them not to come.
func botMatcher(syntax string, kinds []domain.AIBotKind) string {
	matcher := "HeaderRegexp"
	if syntax == "v2" {
		matcher = "HeadersRegexp"
	}
	return matcher + "(`User-Agent`, `(?i)(^|[^a-z0-9-])(" + strings.Join(domain.AIBotNames(kinds), "|") + ")([^a-z0-9-]|$)`) && !Path(`/robots.txt`)"
}

// BotBlockInForce reports whether Traefik accepted the refusal of the AI bots of kinds on router.
func BotBlockInForce(raw *RawDataDTO, router string, kinds []domain.AIBotKind) bool {
	r, ok := raw.Routers[domain.AIBotRouterName(router)+"@file"]
	return ok && r.Status != "disabled" && strings.HasSuffix(r.Rule, botMatcher(raw.Routers[router].RuleSyntax, kinds))
}

// ManagedNames returns the middlewares that enforce o. Their names change with their content,
// so a name that Traefik already uses means that the current choice is in force.
func ManagedNames(o domain.SiteOptions) []string {
	var names []string
	for name := range managedFor(o) {
		names = append(names, name)
	}
	slices.Sort(names) // the allowlist comes first
	return names
}

func managedFor(o domain.SiteOptions) map[string]siteMiddleware {
	out := map[string]siteMiddleware{}
	if len(o.AllowedIPs) > 0 {
		sum := sha256.Sum256([]byte(strings.Join(o.AllowedIPs, ",")))
		out[allowPrefix+hex.EncodeToString(sum[:4])] = siteMiddleware{IPAllowList: &ipAllowList{SourceRange: o.AllowedIPs}}
	}
	if limit, ok := rateLimits[o.RateLimit]; ok {
		out[limitPrefix+string(o.RateLimit)] = siteMiddleware{RateLimit: &limit}
	}
	return out
}

func isManaged(middleware string) bool {
	return strings.HasPrefix(middleware, limitPrefix) || strings.HasPrefix(middleware, allowPrefix)
}

// managedMiddlewares returns, by original router, the Janus middlewares of the copies that
// Traefik has accepted.
func managedMiddlewares(raw *RawDataDTO) map[string][]string {
	out := map[string][]string{}
	for name, r := range raw.Routers {
		original, isCopy := domain.OriginalRouter(name)
		if !isCopy || r.Status == "disabled" {
			continue
		}
		for _, mw := range r.Middlewares {
			if isManaged(mw) {
				out[original] = append(out[original], mw)
			}
		}
	}
	return out
}

// canBeCopied leaves out routers that Traefik itself rejected and those of multi-layer
// routing, which only work together with their parent or children.
func canBeCopied(r RouterDTO) bool {
	return r.Status != "disabled" && r.Service != "" && len(r.EntryPoints) > 0 && r.Priority < maxPriority
}

func copiedSyntax(syntax string) string {
	if syntax == "default" {
		return ""
	}
	return syntax
}

// ownMiddlewares returns the middlewares of r without those of its entrypoint, which the API
// lists first on every router and Traefik adds again to the copy.
func ownMiddlewares(r RouterDTO, entryPoints []EntryPointDTO) []string {
	if len(r.EntryPoints) != 1 {
		return r.Middlewares // Traefik splits a router when its entrypoints have middlewares
	}
	for _, ep := range entryPoints {
		n := len(ep.HTTP.Middlewares)
		if ep.Name == r.EntryPoints[0] && len(r.Middlewares) >= n && slices.Equal(r.Middlewares[:n], ep.HTTP.Middlewares) {
			return r.Middlewares[n:]
		}
	}
	return r.Middlewares
}

// qualified adds the provider of router to a service that does not state one.
func qualified(service, router string) string {
	if _, provider, ok := strings.Cut(router, "@"); ok && !strings.Contains(service, "@") {
		return service + "@" + provider
	}
	return service
}
