package traefik_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/janus-project/janus/domain"
	"github.com/janus-project/janus/internal/infrastructure/traefik"
	"github.com/janus-project/janus/internal/security"
)

// auditFile audits the /api/rawdata answer of a real Traefik 3.8.3 stored in file.
func auditFile(t *testing.T, file string) (domain.NetworkSnapshot, map[string]domain.RouterAudit) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, file)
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
	return snapshot, audits
}

func TestAuditOfRealRawData(t *testing.T) {
	snapshot, audits := auditFile(t, "testdata/rawdata.json")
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

// Here the gate is set on the entrypoint and one chain is nested in another.
func TestAuditOpensChains(t *testing.T) {
	_, audits := auditFile(t, "testdata/rawdata_chain.json")
	if a := audits["chained@file"]; a.Score != 100 {
		t.Errorf("auth, rate limit and allowlist inside chains: score = %d, issues = %v", a.Score, a.Issues)
	}
	if a := audits["plain@file"]; a.Score != 30 {
		t.Errorf("router with only the gate: score = %d, want 30", a.Score)
	}
}

func TestRedirectAndRecursiveChain(t *testing.T) {
	var loop, redirect traefik.MiddlewareDTO
	if err := json.Unmarshal([]byte(`{"chain":{"middlewares":["loop@file"]}}`), &loop); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"redirectScheme":{"scheme":"https"}}`), &redirect); err != nil {
		t.Fatal(err)
	}
	snapshot := traefik.ToSnapshot(&traefik.RawDataDTO{
		Routers: map[string]traefik.RouterDTO{
			"r@file": {Middlewares: []string{"janus-gate@file", "https@file"}},
			"l@file": {Middlewares: []string{"loop@file"}},
		},
		Middlewares: map[string]traefik.MiddlewareDTO{
			"loop@file": loop, "https@file": redirect, "janus-gate@file": {Type: "forwardauth"},
		},
	}, nil, true)
	for _, r := range snapshot.Routers {
		if want := r.Name == "r@file"; r.IsRedirect != want {
			t.Errorf("%s: IsRedirect = %v, want %v", r.Name, r.IsRedirect, want)
		}
	}
}
