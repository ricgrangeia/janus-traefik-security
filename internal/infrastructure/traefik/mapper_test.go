package traefik_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/janus-project/janus/domain"
	"github.com/janus-project/janus/internal/infrastructure/traefik"
	"github.com/janus-project/janus/internal/security"
)

// testdata/rawdata.json is the answer of a real Traefik 3.8.3, which has no "type" field.
func TestAuditOfRealRawData(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, "testdata/rawdata.json")
	}))
	defer srv.Close()

	raw, err := traefik.NewClient(srv.URL).FetchRawData()
	if err != nil {
		t.Fatal(err)
	}
	snapshot := traefik.ToSnapshot(raw, nil, true)
	audits := map[string]domain.RouterAudit{}
	for _, a := range security.NewAuditor().Audit(snapshot).RouterAudits {
		audits[a.Router.Name] = a
	}

	if a := audits["app@file"]; a.Score != 100 {
		t.Errorf("router with auth, rate limit and allowlist: score = %d, issues = %v", a.Score, a.Issues)
	}
	if !audits["redir@file"].Router.IsRedirect {
		t.Error("redirectScheme router not recognised as a redirect")
	}
	if snapshot.HasMiddlewareType(audits["gated@file"].Router, domain.MiddlewareAuth) {
		t.Error("janus-gate must not count as authentication")
	}
}
