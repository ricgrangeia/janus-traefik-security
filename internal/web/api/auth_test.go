package api

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/janus-project/janus/internal/infrastructure/firewall"
)

func TestAuthGateRefusesBlockedIPAnywhereInChain(t *testing.T) {
	dir := t.TempDir()
	shield := firewall.NewShieldService(filepath.Join(dir, "mw.yaml"), filepath.Join(dir, "state.json"), "http://janus:9090")
	const blocked = "203.0.113.5"
	if err := shield.BlockIP(blocked); err != nil {
		t.Fatal(err)
	}
	s := &Server{Shield: shield}

	for name, c := range map[string]struct {
		xff  []string
		real string
		peer string
		want int
	}{
		"blocked client":           {[]string{blocked}, "", "172.18.0.2", http.StatusForbidden},
		"forged entry prepended":   {[]string{"1.2.3.4, " + blocked}, "", "172.18.0.2", http.StatusForbidden},
		"forged separate header":   {[]string{"1.2.3.4", blocked}, "", "172.18.0.2", http.StatusForbidden},
		"client behind a CDN":      {[]string{blocked + ", 198.51.100.1"}, "", "172.18.0.2", http.StatusForbidden},
		"only X-Real-IP":           {nil, blocked, "172.18.0.2", http.StatusForbidden},
		"no headers, blocked peer": {nil, "", blocked, http.StatusForbidden},
		"allowed client":           {[]string{"1.2.3.4, 198.51.100.1"}, "", "172.18.0.2", http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/auth", nil)
			r.RemoteAddr = c.peer + ":40000"
			for _, v := range c.xff {
				r.Header.Add("X-Forwarded-For", v)
			}
			if c.real != "" {
				r.Header.Set("X-Real-IP", c.real)
			}
			w := httptest.NewRecorder()
			s.handleAuth(w, r)
			if w.Code != c.want {
				t.Errorf("status = %d, want %d", w.Code, c.want)
			}
		})
	}
}
