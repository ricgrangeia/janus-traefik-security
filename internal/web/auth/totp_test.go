package auth

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Secret and codes of RFC 6238, appendix B (last 6 digits).
const rfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

func TestTOTPMatchesTheRFC(t *testing.T) {
	for unix, code := range map[int64]string{
		59: "287082", 1111111109: "081804", 1111111111: "050471",
		1234567890: "005924", 2000000000: "279037", 20000000000: "353130",
	} {
		v, err := newTOTPVerifier(rfcSecret)
		if err != nil {
			t.Fatal(err)
		}
		v.now = func() time.Time { return time.Unix(unix, 0) }
		if !v.verify(code) {
			t.Errorf("code %s refused at %d", code, unix)
		}
	}
}

func TestTOTPWindowAndReuse(t *testing.T) {
	v, _ := newTOTPVerifier(strings.ToLower("GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ"))
	const step = 1000
	v.now = func() time.Time { return time.Unix(step*totpPeriod, 0) }

	for _, bad := range []string{"", "12345", "abcdef", totpCode(v.key, step-2), totpCode(v.key, step+2)} {
		if v.verify(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	if !v.verify(totpCode(v.key, step-1)) {
		t.Error("the previous code was refused")
	}
	if !v.verify(totpCode(v.key, step)) {
		t.Error("the current code was refused")
	}
	if v.verify(totpCode(v.key, step)) || v.verify(totpCode(v.key, step-1)) {
		t.Error("a used code was accepted again")
	}
}

func TestNewTOTPSecretIsUsable(t *testing.T) {
	a, err := NewTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewTOTPSecret()
	if a == b {
		t.Error("the same secret twice")
	}
	if _, err := newTOTPVerifier(a); err != nil {
		t.Errorf("own secret refused: %v", err)
	}
}

func newTOTPGuard(t *testing.T) *Guard {
	t.Helper()
	g := NewGuard("x", "")
	if err := g.RequireTOTP(rfcSecret); err != nil {
		t.Fatal(err)
	}
	g.verify = func(password, _ string) bool { return password == "right" }
	return g
}

func loginWithCode(g *Guard, remote, password, code string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/api/login",
		strings.NewReader(fmt.Sprintf(`{"password":%q,"code":%q}`, password, code)))
	r.RemoteAddr = remote + ":40000"
	w := httptest.NewRecorder()
	g.HandleLogin(w, r)
	return w
}

func currentCode(g *Guard) string {
	return totpCode(g.second.verifier.key, time.Now().Unix()/totpPeriod)
}

func TestLoginNeedsPasswordAndCode(t *testing.T) {
	g := newTOTPGuard(t)
	wrongPassword := loginWithCode(g, "203.0.113.5", "wrong", currentCode(g))
	noCode := loginWithCode(g, "203.0.113.5", "right", "")
	if wrongPassword.Code != http.StatusUnauthorized || noCode.Code != http.StatusUnauthorized {
		t.Fatalf("status %d and %d, want 401", wrongPassword.Code, noCode.Code)
	}
	if wrongPassword.Body.String() != noCode.Body.String() {
		t.Error("the answer tells which of the two was wrong")
	}
	if len(noCode.Result().Cookies()) != 0 {
		t.Error("session given without a code")
	}
	// The wrong password above must not have used up the code.
	if w := loginWithCode(g, "203.0.113.5", "right", currentCode(g)); w.Code != http.StatusOK {
		t.Errorf("status %d with password and code, want 200", w.Code)
	}
}

func TestWrongCodesAreLimitedAcrossAddresses(t *testing.T) {
	g := newTOTPGuard(t)
	for i := range loginMaxTries {
		if w := loginWithCode(g, fmt.Sprintf("203.0.113.%d", i), "right", "bad"); w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status %d", i, w.Code)
		}
	}
	if w := loginWithCode(g, "198.51.100.1", "right", currentCode(g)); w.Code != http.StatusTooManyRequests {
		t.Errorf("status %d from a new address, want 429", w.Code)
	}
}

func TestInvalidTOTPSecretRefusesLogins(t *testing.T) {
	g := NewGuard("x", "")
	g.verify = func(_, _ string) bool { return true }
	if err := g.RequireTOTP("not base32!"); err == nil {
		t.Fatal("invalid secret accepted")
	}
	if w := loginWithCode(g, "203.0.113.5", "right", ""); w.Code != http.StatusServiceUnavailable {
		t.Errorf("status %d, want 503", w.Code)
	}
}

func TestStatusTellsWhetherACodeIsNeeded(t *testing.T) {
	for want, g := range map[bool]*Guard{true: newTOTPGuard(t), false: NewGuard("x", "")} {
		w := httptest.NewRecorder()
		g.HandleStatus(w, httptest.NewRequest(http.MethodGet, "/api/auth/status", nil))
		var body struct {
			TOTP bool `json:"totp"`
		}
		if err := json.NewDecoder(w.Body).Decode(&body); err != nil || body.TOTP != want {
			t.Errorf("totp = %v (%v), want %v", body.TOTP, err, want)
		}
	}
}
