package auth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"rsc.io/qr"

	"github.com/janus-project/janus/internal/infrastructure/atomicfile"
)

const totpQRScale = 6 // pixels per module

// secondStep holds the state of the authenticator code, which the dashboard can change.
type secondStep struct {
	mu       sync.RWMutex
	verifier *totpVerifier // nil = no code asked for
	invalid  bool          // asked for with an unusable secret: every login is refused
	fixed    bool          // comes from the environment, so the dashboard cannot change it
	path     string        // where the dashboard keeps the secret; empty = it cannot
	pending  string        // secret shown in the dashboard and not confirmed yet

	wanted atomic.Bool // a secret was set when Janus started, usable or not
}

func (s *secondStep) current() (v *totpVerifier, invalid bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.verifier, s.invalid
}

// RequireTOTP makes the login ask also for the code of an authenticator app.
// With an invalid secret every login is refused, rather than going on without the code.
func (g *Guard) RequireTOTP(secret string) error {
	v, err := newTOTPVerifier(secret)
	g.second.mu.Lock()
	defer g.second.mu.Unlock()
	g.second.verifier, g.second.invalid, g.second.fixed = v, err != nil, true
	g.second.wanted.Store(true)
	return err
}

// UseTOTPFile lets the dashboard turn the code on and off, keeping the secret in path,
// and turns it on if the file exists. An unusable file refuses every login.
func (g *Guard) UseTOTPFile(path string) error {
	g.second.mu.Lock()
	defer g.second.mu.Unlock()
	g.second.path = path
	secret, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	g.second.wanted.Store(true)
	if err == nil {
		g.second.verifier, err = newTOTPVerifier(strings.TrimSpace(string(secret)))
	}
	g.second.invalid = err != nil
	return err
}

// HandleTOTP tells the dashboard whether the code is on and whether it can be changed there.
func (g *Guard) HandleTOTP(w http.ResponseWriter, _ *http.Request) {
	g.second.mu.RLock()
	defer g.second.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]bool{
		"enabled":  g.second.verifier != nil,
		"editable": g.Enabled() && !g.second.fixed && g.second.path != "",
	})
}

// HandleTOTPSetup gives a new secret and its QR code. Nothing changes until it is confirmed.
func (g *Guard) HandleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	g.second.mu.Lock()
	defer g.second.mu.Unlock()
	if !g.canChangeTOTP(w, r) {
		return
	}
	if g.second.verifier != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "already on — turn it off first"})
		return
	}
	secret, err := NewTOTPSecret()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not create the key"})
		return
	}
	code, err := qr.Encode(TOTPURL(secret), qr.M)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not create the QR code"})
		return
	}
	code.Scale = totpQRScale
	g.second.pending = secret
	writeJSON(w, http.StatusOK, map[string]string{
		"secret": secret,
		"qr":     "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG()),
	})
}

// HandleTOTPEnable turns the code on, once a code proves that the app has the secret.
func (g *Guard) HandleTOTPEnable(w http.ResponseWriter, r *http.Request) {
	code := readCode(w, r) // before the lock: logins must not wait for a slow request
	g.second.mu.Lock()
	defer g.second.mu.Unlock()
	if !g.canChangeTOTP(w, r) {
		return
	}
	if g.second.pending == "" {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "the QR code is no longer valid — open this window again"})
		return
	}
	v, err := newTOTPVerifier(g.second.pending)
	if err != nil || !v.verify(code) {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "wrong code — check the clock of the server and of the phone"})
		return
	}
	if err := atomicfile.Write(g.second.path, []byte(g.second.pending+"\n"), 0o600); err != nil {
		slog.Error("could not save the login secret", "path", g.second.path, "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save — see the Janus log"})
		return
	}
	g.second.verifier, g.second.pending = v, ""
	if c, err := r.Cookie(CookieName); err == nil {
		g.sessions.RevokeOthers(c.Value) // they came in without a code
	}
	slog.Info("login code turned on", "ip", g.clientIP(r))
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// HandleTOTPDisable turns the code off. It asks for a code, so that an open session is not enough.
func (g *Guard) HandleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	code := readCode(w, r) // before the lock: logins must not wait for a slow request
	g.second.mu.Lock()
	defer g.second.mu.Unlock()
	if !g.canChangeTOTP(w, r) {
		return
	}
	if g.second.verifier == nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "already off"})
		return
	}
	if !g.attempts.take(codeAttempts) {
		writeTooManyAttempts(w)
		return
	}
	if !g.second.verifier.verify(code) {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "wrong code"})
		return
	}
	if err := os.Remove(g.second.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("could not remove the login secret", "path", g.second.path, "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save — see the Janus log"})
		return
	}
	g.attempts.reset(codeAttempts)
	g.second.verifier = nil
	slog.Info("login code turned off", "ip", g.clientIP(r))
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// canChangeTOTP answers the request itself when it returns false. The API token is not
// enough: scripts have no reason to change the login. Call it with second.mu held.
func (g *Guard) canChangeTOTP(w http.ResponseWriter, r *http.Request) bool {
	switch {
	case !g.Enabled():
		writeJSON(w, http.StatusConflict, map[string]string{"error": "set JANUS_ADMIN_PASSWORD_HASH first"})
	case !g.hasSession(r):
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "sign in to the dashboard to change this"})
	case g.second.fixed:
		writeJSON(w, http.StatusConflict, map[string]string{"error": "set by JANUS_TOTP_SECRET — remove it to manage this here"})
	case g.second.path == "":
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "not available on this instance"})
	default:
		return true
	}
	return false
}

func readCode(w http.ResponseWriter, r *http.Request) string {
	var body struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLoginBody)).Decode(&body); err != nil {
		return ""
	}
	return body.Code
}
