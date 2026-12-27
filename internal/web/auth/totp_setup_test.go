package auth

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newFileGuard(t *testing.T, path string) (*Guard, *http.Cookie) {
	t.Helper()
	g := NewGuard("x", "token")
	g.verify = func(password, _ string) bool { return password == "right" }
	if err := g.UseTOTPFile(path); err != nil {
		t.Fatal(err)
	}
	id, err := g.sessions.Create()
	if err != nil {
		t.Fatal(err)
	}
	return g, &http.Cookie{Name: CookieName, Value: id}
}

func post(h http.HandlerFunc, session *http.Cookie, code string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(fmt.Sprintf(`{"code":%q}`, code)))
	r.Header.Set("Authorization", "Bearer token")
	if session != nil {
		r.AddCookie(session)
	}
	w := httptest.NewRecorder()
	h(w, r)
	return w
}

func TestTOTPTurnedOnAndOffInTheDashboard(t *testing.T) {
	path := filepath.Join(t.TempDir(), "totp_secret")
	g, session := newFileGuard(t, path)
	other, _ := g.sessions.Create()

	w := post(g.HandleTOTPSetup, session, "")
	var setup struct{ Secret, QR string }
	if err := json.NewDecoder(w.Body).Decode(&setup); err != nil || !strings.HasPrefix(setup.QR, "data:image/png;base64,") {
		t.Fatalf("setup: status %d, %v", w.Code, err)
	}
	if w := post(g.HandleTOTPEnable, session, "bad"); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("wrong code: status %d", w.Code)
	}
	if w := loginWithCode(g, "203.0.113.5", "right", ""); w.Code != http.StatusOK {
		t.Fatalf("an unconfirmed key already asks for the code: status %d", w.Code)
	}

	v, _ := newTOTPVerifier(setup.Secret)
	if w := post(g.HandleTOTPEnable, session, totpCode(v.key, time.Now().Unix()/totpPeriod)); w.Code != http.StatusOK {
		t.Fatalf("enable: status %d %s", w.Code, w.Body)
	}
	if g.sessions.Validate(other) || !g.sessions.Validate(session.Value) {
		t.Error("turning it on must end the other sessions and keep this one")
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("secret file: %v %v", info, err)
	}
	if w := loginWithCode(g, "203.0.113.5", "right", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("login without a code: status %d", w.Code)
	}

	g, session = newFileGuard(t, path) // restart
	if w := loginWithCode(g, "203.0.113.5", "right", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("login without a code after a restart: status %d", w.Code)
	}
	if w := post(g.HandleTOTPSetup, session, ""); w.Code != http.StatusConflict {
		t.Errorf("a new key replaced the one in use: status %d", w.Code)
	}
	if w := post(g.HandleTOTPDisable, session, "bad"); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("turned off with a wrong code: status %d", w.Code)
	}
	if w := post(g.HandleTOTPDisable, session, currentCode(g)); w.Code != http.StatusOK {
		t.Fatalf("disable: status %d", w.Code)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("secret file still there: %v", err)
	}
	if w := loginWithCode(g, "203.0.113.5", "right", ""); w.Code != http.StatusOK {
		t.Errorf("login after turning it off: status %d", w.Code)
	}
}

func TestTOTPChangesNeedASessionAndNoEnvironmentSecret(t *testing.T) {
	g, session := newFileGuard(t, filepath.Join(t.TempDir(), "totp_secret"))
	for name, h := range map[string]http.HandlerFunc{"setup": g.HandleTOTPSetup, "enable": g.HandleTOTPEnable, "disable": g.HandleTOTPDisable} {
		if w := post(h, nil, ""); w.Code != http.StatusForbidden {
			t.Errorf("%s with only the API token: status %d, want 403", name, w.Code)
		}
	}
	if err := g.RequireTOTP(rfcSecret); err != nil {
		t.Fatal(err)
	}
	if w := post(g.HandleTOTPDisable, session, currentCode(g)); w.Code != http.StatusConflict {
		t.Errorf("turned off a secret of the environment: status %d", w.Code)
	}
}

func TestUnusableTOTPFileRefusesLogins(t *testing.T) {
	path := filepath.Join(t.TempDir(), "totp_secret")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	g := NewGuard("x", "")
	g.verify = func(_, _ string) bool { return true }
	if err := g.UseTOTPFile(path); err == nil {
		t.Fatal("empty file accepted")
	}
	if w := loginWithCode(g, "203.0.113.5", "right", ""); w.Code != http.StatusServiceUnavailable {
		t.Errorf("status %d, want 503", w.Code)
	}
}

func TestTOTPWithoutAPasswordClosesTheDashboard(t *testing.T) {
	g := NewGuard("", "")
	if g.Enabled() {
		t.Fatal("authentication on with nothing set")
	}
	if err := g.RequireTOTP(rfcSecret); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	g.Middleware(http.NotFoundHandler()).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if w.Code != http.StatusUnauthorized {
		t.Errorf("dashboard: status %d, want 401", w.Code)
	}
	if w := loginWithCode(g, "203.0.113.5", "any", currentCode(g)); w.Code != http.StatusServiceUnavailable {
		t.Errorf("login: status %d, want 503", w.Code)
	}
}

// slowBody says when it starts being read and then blocks until released.
type slowBody struct{ reading, release chan struct{} }

func (b slowBody) Read([]byte) (int, error) {
	close(b.reading)
	<-b.release
	return 0, io.EOF
}

func TestSlowTOTPRequestDoesNotHoldUpLogins(t *testing.T) {
	g, session := newFileGuard(t, filepath.Join(t.TempDir(), "totp"))
	post(g.HandleTOTPSetup, session, "")
	for name, h := range map[string]http.HandlerFunc{"enable": g.HandleTOTPEnable, "disable": g.HandleTOTPDisable} {
		if name == "disable" {
			if err := g.RequireTOTP(testTOTPSecret(t)); err != nil {
				t.Fatal(err)
			}
			g.second.fixed = false
		}
		body := slowBody{make(chan struct{}), make(chan struct{})}
		req := httptest.NewRequest(http.MethodPost, "/", body)
		req.AddCookie(session)
		done := make(chan struct{})
		go func() { defer close(done); h(httptest.NewRecorder(), req) }()
		<-body.reading
		if !g.second.mu.TryRLock() {
			t.Errorf("%s: logins wait for the request", name)
		} else {
			g.second.mu.RUnlock()
		}
		close(body.release)
		<-done
	}
}

func testTOTPSecret(t *testing.T) string {
	t.Helper()
	secret, err := NewTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	return secret
}
