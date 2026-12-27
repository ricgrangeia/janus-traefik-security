package app

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/janus-project/janus/domain"
	"github.com/janus-project/janus/internal/infrastructure/traefik"
	"github.com/janus-project/janus/internal/security"
)

type fakeTraefik struct {
	raw string
	err error
}

func (f *fakeTraefik) FetchRawData() (*traefik.RawDataDTO, error) {
	if f.err != nil {
		return nil, f.err
	}
	var raw traefik.RawDataDTO
	return &raw, json.Unmarshal([]byte(f.raw), &raw)
}

func (f *fakeTraefik) FetchEntryPoints() ([]traefik.EntryPointDTO, error) {
	var eps []traefik.EntryPointDTO
	return eps, json.Unmarshal([]byte(`[{"name":"websecure","http":{"middlewares":["janus-gate@file"]}}]`), &eps)
}

type memorySiteOptions domain.SiteOptionsByKey

func (m memorySiteOptions) SiteOptions() (domain.SiteOptionsByKey, error) {
	return domain.SiteOptionsByKey(m), nil
}

func (m memorySiteOptions) SaveSiteOptions(keys []string, o domain.SiteOptions) error {
	for _, k := range keys {
		delete(m, k)
		if !o.IsZero() {
			m[k] = o
		}
	}
	return nil
}

const (
	cloudRouter = `"cloud@docker":{"entryPoints":["websecure"],"middlewares":["janus-gate@file","hsts@docker"],"service":"cloud","rule":"Host(` + "`cloud.test`" + `)","priority":18,"status":"enabled","tls":{"options":"default","certResolver":"le","domains":[{"main":"cloud.test"}]}}`
	davRouter   = `"dav@docker":{"entryPoints":["websecure"],"middlewares":["janus-gate@file"],"service":"dav","rule":"Host(` + "`cloud.test`) && PathPrefix(`/dav`" + `)","priority":41,"status":"enabled","tls":{}}`
	otherRouter = `"other@docker":{"entryPoints":["websecure"],"service":"other","rule":"Host(` + "`other.test`" + `)","priority":18,"status":"enabled","tls":{}}`
	allServices = `"services":{"cloud@docker":{},"dav@docker":{},"other@docker":{}}`
	allRouters  = `{"routers":{` + cloudRouter + `,` + davRouter + `,` + otherRouter + `},` + allServices + `}`
)

type fileRouter struct {
	Rule        string
	Priority    int
	Middlewares []string
	Service     string
	TLS         map[string]any
}

func newTestSites(t *testing.T) (*SiteService, *fakeTraefik, func() map[string]fileRouter) {
	t.Helper()
	src := &fakeTraefik{raw: allRouters}
	path := filepath.Join(t.TempDir(), "rules", "janus-sites.yaml")
	return NewSiteService(src, memorySiteOptions{}, path), src, func() map[string]fileRouter {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var file struct {
			HTTP struct{ Routers map[string]fileRouter }
		}
		if err := json.Unmarshal(data, &file); err != nil {
			t.Fatal(err)
		}
		return file.HTTP.Routers
	}
}

func mustSaveSite(t *testing.T, s *SiteService, router string, o domain.SiteOptions) {
	t.Helper()
	if syncErr, err := s.Save(router, o); syncErr != nil || err != nil {
		t.Fatal(syncErr, err)
	}
}

func TestSiteRulesCopyEveryRouterOfTheDomain(t *testing.T) {
	s, _, routers := newTestSites(t)
	if err := s.Sync(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.path); !os.IsNotExist(err) {
		t.Error("a file was written before any option was chosen")
	}

	mustSaveSite(t, s, "dav@docker", domain.SiteOptions{RateLimit: domain.RateRelaxed, AllowedIPs: []string{"10.0.0.1"}})
	got := routers()
	if len(got) != 2 {
		t.Fatalf("copies = %v, want cloud and dav", got)
	}
	cloud := got["janus-site-cloud.docker"]
	if cloud.Priority != 19 || cloud.Service != "cloud@docker" || cloud.TLS["certResolver"] != "le" || cloud.TLS["domains"] == nil {
		t.Errorf("copy = %+v", cloud)
	}
	// The gate comes from the entrypoint, so Traefik adds it to the copy by itself.
	if m := cloud.Middlewares; len(m) != 3 || !strings.HasPrefix(m[0], "janus-allow-") || m[1] != "janus-limit-relaxed" || m[2] != "hsts@docker" {
		t.Errorf("middlewares = %v", m)
	}
	if p := got["janus-site-dav.docker"].Priority; p != 42 {
		t.Errorf("dav priority = %d, want 42", p)
	}

	mustSaveSite(t, s, "cloud@docker", domain.SiteOptions{Login: domain.LoginApp})
	if data, _ := os.ReadFile(s.path); string(data) != "{}\n" {
		t.Errorf("file without rules = %s", data)
	}
}

func TestSiteRulesSurviveAStoppedApplication(t *testing.T) {
	s, src, routers := newTestSites(t)
	mustSaveSite(t, s, "cloud@docker", domain.SiteOptions{RateLimit: domain.RateNormal})

	src.raw = `{"routers":{` + otherRouter + `},"services":{"other@docker":{}}}`
	restarted := NewSiteService(src, s.repo, s.path) // Janus restarts too
	if err := restarted.Sync(); err != nil {
		t.Fatal(err)
	}
	if got := routers(); len(got) != 2 || !slices.Equal(got["janus-site-cloud.docker"].Middlewares, []string{"janus-limit-normal", "hsts@docker"}) {
		t.Errorf("stopped application: copies = %v", got)
	}

	restarted.missing["cloud@docker"] = time.Now().Add(-2 * missingSiteGrace)
	if err := restarted.Sync(); err != nil {
		t.Fatal(err)
	}
	if got := routers(); len(got) != 1 {
		t.Errorf("one copy expired: copies = %v", got)
	}

	// The service is there without the router: the route was removed on purpose.
	src.raw = `{"routers":{` + cloudRouter + `},` + allServices + `}`
	if err := restarted.Sync(); err != nil {
		t.Fatal(err)
	}
	if got := routers(); len(got) != 1 || got["janus-site-cloud.docker"].Priority != 19 {
		t.Errorf("removed route: copies = %v", got)
	}
}

func TestSiteRulesStayWhenTraefikIsUnreachable(t *testing.T) {
	s, src, routers := newTestSites(t)
	mustSaveSite(t, s, "other@docker", domain.SiteOptions{RateLimit: domain.RateNormal})
	src.err = errors.New("down")
	if err := s.Sync(); err == nil {
		t.Error("no error reported")
	}
	if len(routers()) != 1 {
		t.Error("rules lost")
	}
}

// Nextcloud goes from 30 to 70 with its own login, and to 90 with the limit in force.
func TestSiteOptionsChangeTheScore(t *testing.T) {
	s, src, _ := newTestSites(t)
	score := func() int {
		raw, _ := src.FetchRawData()
		for _, a := range security.NewAuditor().Audit(s.Decorate(traefik.ToSnapshot(raw, nil, true))).RouterAudits {
			if a.Router.Name == "other@docker" {
				return a.Score
			}
			if strings.HasPrefix(a.Router.Name, "janus-") {
				t.Errorf("%s shown as a site", a.Router.Name)
			}
		}
		return -1
	}
	active := func() bool {
		site, err := s.Site("other@docker")
		if err != nil {
			t.Fatal(err)
		}
		return site.Active
	}
	if got := score(); got != 30 {
		t.Errorf("score = %d, want 30", got)
	}
	mustSaveSite(t, s, "other@docker", domain.SiteOptions{Login: domain.LoginTraefik})
	if got := score(); got != 30 {
		t.Errorf("a login in Traefik that is not there: score = %d, want 30", got)
	}
	mustSaveSite(t, s, "other@docker", domain.SiteOptions{Login: domain.LoginApp, RateLimit: domain.RateRelaxed})
	if got := score(); got != 70 || active() {
		t.Errorf("limit not loaded by Traefik yet: score = %d, active = %v, want 70, false", got, active())
	}

	copied := `,"janus-site-other.docker@file":{"entryPoints":["websecure"],"middlewares":["janus-limit-relaxed@file"],"service":"other@docker","rule":"Host(` + "`other.test`" + `)","priority":19,"status":"enabled"}},` +
		`"middlewares":{"janus-limit-relaxed@file":{"rateLimit":{"average":100},"status":"enabled"}},` + allServices + `}`
	src.raw = `{"routers":{` + otherRouter + copied
	if got := score(); got != 90 || !active() {
		t.Errorf("limit in force: score = %d, active = %v, want 90, true", got, active())
	}
	if _, err := s.Site("nope@docker"); !errors.Is(err, ErrUnknownRouter) {
		t.Errorf("err = %v", err)
	}
}

func TestTrapGetsItsOwnRoute(t *testing.T) {
	s, src, routers := newTestSites(t)
	s.WithTrap("http://janus:9091")
	mustSaveSite(t, s, "other@docker", domain.SiteOptions{TrapPath: "/backup/"})
	got := routers()
	trap := got["janus-trap-other.docker"]
	if len(got) != 1 || trap.Rule != "(Host(`other.test`)) && (Path(`/backup`) || PathPrefix(`/backup/`))" ||
		trap.Priority != 20 || trap.Service != "janus-trap" || !slices.Equal(trap.Middlewares, []string{"janus-limit-normal"}) || trap.TLS == nil {
		t.Errorf("routers %+v", got)
	}

	// Traefik now has it: it is in force, and is not taken for a site.
	src.raw = strings.Replace(allRouters, otherRouter, otherRouter+`,"janus-trap-other.docker@file":{"entryPoints":["websecure"],"service":"janus-trap","rule":"`+trap.Rule+`","priority":20,"status":"enabled"}`, 1)
	state, err := s.Site("other@docker")
	if err != nil || !state.TrapActive || state.Active || len(state.Routers) != 1 {
		t.Errorf("state %+v, %v", state, err)
	}
	if _, err := s.Site("janus-trap-other.docker@file"); !errors.Is(err, ErrUnknownRouter) {
		t.Errorf("the trap is shown as a site: %v", err)
	}
}

func TestAIBotBlockGetsItsOwnRoute(t *testing.T) {
	s, src, routers := newTestSites(t)
	mustSaveSite(t, s, "other@docker", domain.SiteOptions{BlockBots: []domain.AIBotKind{domain.AIBotTraining}})
	got := routers()
	block := got["janus-bots-other.docker"]
	if len(got) != 1 || !strings.HasPrefix(block.Rule, "(Host(`other.test`)) && HeaderRegexp(`User-Agent`, `(?i)") ||
		!strings.Contains(block.Rule, "GPTBot") || strings.Contains(block.Rule, "ChatGPT-User") || !strings.HasSuffix(block.Rule, "&& !Path(`/robots.txt`)") ||
		block.Priority != 21 || !slices.Equal(block.Middlewares, []string{"janus-no-bots"}) || block.TLS == nil {
		t.Errorf("routers %+v", got)
	}

	src.raw = strings.Replace(allRouters, otherRouter, otherRouter+`,"janus-bots-other.docker@file":{"entryPoints":["websecure"],"service":"janus-no-bots","rule":"`+block.Rule+`","priority":21,"status":"enabled"}`, 1)
	state, err := s.Site("other@docker")
	if err != nil || !state.BotsActive || state.Active || len(state.Routers) != 1 {
		t.Errorf("state %+v, %v", state, err)
	}
	if _, err := s.Site("janus-bots-other.docker@file"); !errors.Is(err, ErrUnknownRouter) {
		t.Errorf("the block is shown as a site: %v", err)
	}
	// Another choice is not in force until Traefik takes it.
	mustSaveSite(t, s, "other@docker", domain.SiteOptions{BlockBots: []domain.AIBotKind{domain.AIBotSearch}})
	if state, _ := s.Site("other@docker"); state.BotsActive {
		t.Error("the old block passes for the new one")
	}
	mustSaveSite(t, s, "other@docker", domain.SiteOptions{})
	if got := routers(); len(got) != 0 {
		t.Errorf("still there: %+v", got)
	}
}
