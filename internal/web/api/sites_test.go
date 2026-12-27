package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/janus-project/janus/internal/app"
	"github.com/janus-project/janus/internal/infrastructure/storage"
	"github.com/janus-project/janus/internal/infrastructure/traefik"
	"github.com/janus-project/janus/internal/web/auth"
)

func newSitesTestServer(t *testing.T) *Server {
	t.Helper()
	traefikAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/entrypoints" {
			_, _ = w.Write([]byte(`[]`))
			return
		}
		_, _ = w.Write([]byte(`{"routers":{"app@docker":{"entryPoints":["websecure"],"service":"app","rule":"Host(` + "`app.test`" + `)","priority":16,"status":"enabled"},"tenants@docker":{"entryPoints":["websecure"],"service":"app","rule":"HostRegexp(` + "`^[a-z]+[.]other[.]test$`" + `)","priority":100,"status":"enabled"}}}`))
	}))
	t.Cleanup(traefikAPI.Close)
	dir := t.TempDir()
	repo, err := storage.NewSQLiteRepository(filepath.Join(dir, "janus.db"))
	if err != nil {
		t.Fatal(err)
	}
	sites := app.NewSiteService(traefik.NewClient(traefikAPI.URL), repo, filepath.Join(dir, "janus-sites.yaml"))
	return &Server{Sites: sites, StaticFS: fstest.MapFS{}}
}

func putSite(s *Server, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/v1/site", strings.NewReader(body)))
	return rec
}

func TestSiteOptionsAreStored(t *testing.T) {
	s := newSitesTestServer(t)
	if rec := putSite(s, `{"router":"app@docker","login":"app","rate_limit":"normal","allowed_ips":["10.0.0.9/8"],"block_ai_bots":["training"]}`); rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	rec := doAccess(t, s, http.MethodGet, "/api/v1/site?router=app@docker")
	var got SiteDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Login != "app" || got.RateLimit != "normal" || len(got.AllowedIPs) != 1 || got.AllowedIPs[0] != "10.0.0.0/8" || !got.HasRules || got.Active ||
		len(got.BlockAIBots) != 1 || got.BlockAIBots[0] != "training" || got.BotsActive {
		t.Errorf("got %+v", got)
	}
}

func TestSiteRuleShownWithoutDomain(t *testing.T) {
	s := newSitesTestServer(t)
	for router, want := range map[string]string{
		"app@docker":     "",
		"tenants@docker": "HostRegexp(`^[a-z]+[.]other[.]test$`)",
	} {
		rec := doAccess(t, s, http.MethodGet, "/api/v1/site?router="+router)
		var got SiteDTO
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Rule != want || got.HasDomain != (want == "") {
			t.Errorf("%s: rule %q, has_domain %v", router, got.Rule, got.HasDomain)
		}
	}
}

func TestSiteOptionsRejected(t *testing.T) {
	s := newSitesTestServer(t)
	for body, want := range map[string]int{
		`{"router":"app@docker","allowed_ips":["10.0.0"]}`:   http.StatusBadRequest,
		`{"router":"app@docker","alowed_ips":["10.0.0.1"]}`:  http.StatusBadRequest,
		`{"router":"app@docker","login":"x"}`:                http.StatusBadRequest,
		`{"router":"app@docker","block_ai_bots":["GPTBot"]}`: http.StatusBadRequest,
		`{"router":"missing@docker","rate_limit":"relaxed"}`: http.StatusNotFound,
	} {
		if rec := putSite(s, body); rec.Code != want {
			t.Errorf("%s: status = %d, want %d", body, rec.Code, want)
		}
	}
	s.Guard = auth.NewGuard("some-hash", "")
	if rec := putSite(s, `{"router":"app@docker"}`); rec.Code != http.StatusUnauthorized {
		t.Errorf("without a session: status = %d", rec.Code)
	}
}
