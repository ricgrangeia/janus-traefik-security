package domain

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// LoginKind says how visitors sign in to a site. Janus cannot see a login that lives inside
// the application, so the administrator states it.
type LoginKind string

const (
	LoginUnset   LoginKind = ""
	LoginApp     LoginKind = "app"     // the application has its own login
	LoginTraefik LoginKind = "traefik" // protected by an authentication middleware
	LoginPublic  LoginKind = "public"  // open to everyone on purpose
)

// NeedsAuthMiddleware reports whether a site without an authentication middleware is a problem.
func (k LoginKind) NeedsAuthMiddleware() bool { return k != LoginApp && k != LoginPublic }

// RateLevel is how many requests per second each visitor may make to a site.
type RateLevel string

const (
	RateOff     RateLevel = ""
	RateNormal  RateLevel = "normal"
	RateRelaxed RateLevel = "relaxed" // for applications that make many requests, such as file sync
)

// maxAllowedIPs keeps the generated Traefik file at a sane size.
const maxAllowedIPs = 200

// SiteOptions are the administrator's choices for one site.
type SiteOptions struct {
	Login      LoginKind
	RateLimit  RateLevel
	AllowedIPs []string    // addresses or CIDR ranges; empty = everyone
	TrapPath   string      // where the trap for AI agents is served; empty = no trap
	BlockBots  []AIBotKind // declared AI bots that get a 403; empty = none
}

// HasRules reports whether visitors of the site are limited in any way. The trap and
// the refusal of AI bots have routers of their own and do not count.
func (o SiteOptions) HasRules() bool { return o.RateLimit != RateOff || len(o.AllowedIPs) > 0 }

// IsZero reports whether nothing was chosen.
func (o SiteOptions) IsZero() bool {
	return o.Login == LoginUnset && !o.HasRules() && o.TrapPath == "" && len(o.BlockBots) == 0
}

// Normalized validates the options and returns them with every address in its canonical form.
func (o SiteOptions) Normalized() (SiteOptions, error) {
	if !slices.Contains([]LoginKind{LoginUnset, LoginApp, LoginTraefik, LoginPublic}, o.Login) {
		return o, fmt.Errorf("unknown login type %q", o.Login)
	}
	if !slices.Contains([]RateLevel{RateOff, RateNormal, RateRelaxed}, o.RateLimit) {
		return o, fmt.Errorf("unknown rate limit %q", o.RateLimit)
	}
	trap, err := normalizeTrapPath(o.TrapPath)
	if err != nil {
		return o, err
	}
	o.TrapPath = trap
	if o.BlockBots, err = normalizeAIBotKinds(o.BlockBots); err != nil {
		return o, err
	}
	var ips []string
	for _, text := range o.AllowedIPs {
		ip, err := normalizeRange(text)
		if err != nil {
			return o, err
		}
		ips = append(ips, ip)
	}
	slices.Sort(ips)
	o.AllowedIPs = slices.Compact(ips)
	if len(o.AllowedIPs) > maxAllowedIPs {
		return o, fmt.Errorf("at most %d addresses are allowed", maxAllowedIPs)
	}
	return o, nil
}

func normalizeRange(text string) (string, error) {
	text = strings.TrimSpace(text)
	if addr, err := netip.ParseAddr(text); err == nil && addr.Zone() == "" {
		return addr.Unmap().String(), nil
	}
	if prefix, err := netip.ParsePrefix(text); err == nil {
		return prefix.Masked().String(), nil
	}
	return "", fmt.Errorf("invalid IP address or range: %q", text)
}

// SiteOptionsRepository stores the options under each key of the site.
type SiteOptionsRepository interface {
	SiteOptions() (SiteOptionsByKey, error)
	SaveSiteOptions(keys []string, o SiteOptions) error
}

// SiteOptionsByKey holds the stored options of every site.
type SiteOptionsByKey map[string]SiteOptions

// For returns the options of the site with the given keys. When sites with different
// options were merged, the first key that has any wins.
func (m SiteOptionsByKey) For(keys []string) SiteOptions {
	for _, k := range keys {
		if o, ok := m[k]; ok {
			return o
		}
	}
	return SiteOptions{}
}

// Site is a group of routers that share domains, and so share the same options.
type Site struct {
	Keys    []string // sorted
	Routers []Router
}

var (
	// A "!" before the matcher excludes the domain, so those are left out.
	hostMatcher = regexp.MustCompile(`(?i)(^|[^!\w])\s*Host\(([^)]*)\)`)
	quotedValue = regexp.MustCompile("[`\"]([^`\"]+)[`\"]")
)

// SiteKeys returns the domains of a router rule, sorted. A rule without domains is a site of
// its own, identified by the router name.
func SiteKeys(routerName, rule string) []string {
	var keys []string
	for _, m := range hostMatcher.FindAllStringSubmatch(rule, -1) {
		for _, host := range quotedValue.FindAllStringSubmatch(m[2], -1) {
			keys = append(keys, strings.ToLower(host[1]))
		}
	}
	if len(keys) == 0 {
		return []string{routerName}
	}
	slices.Sort(keys)
	return slices.Compact(keys)
}

// GroupSites joins the routers that have a domain in common, directly or through another router.
func GroupSites(routers []Router) []Site {
	var sites []Site
	for _, r := range routers {
		joined := Site{Keys: SiteKeys(r.Name, r.Rule), Routers: []Router{r}}
		rest := sites[:0:0]
		for _, s := range sites {
			if slices.ContainsFunc(s.Keys, func(k string) bool { return slices.Contains(joined.Keys, k) }) {
				joined.Keys = append(joined.Keys, s.Keys...)
				joined.Routers = append(joined.Routers, s.Routers...)
			} else {
				rest = append(rest, s)
			}
		}
		slices.Sort(joined.Keys)
		joined.Keys = slices.Compact(joined.Keys)
		sites = append(rest, joined)
	}
	return sites
}
