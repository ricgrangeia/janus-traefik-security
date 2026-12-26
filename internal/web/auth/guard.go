package auth

import (
	"crypto/subtle"
	"encoding/json"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	CookieName     = "janus_session"
	loginWindow    = 15 * time.Minute
	loginMaxTries  = 5
	defaultSessTTL = 8 * time.Hour

	maxLoginBody     = 4 << 10          // bytes
	maxVerifications = 2                // each password check takes 64 MB
	verifyWait       = 10 * time.Second // longest wait for a free check
	maxTrackedLogins = 1000             // above this, finished windows are removed
)

// Guard enforces authentication on protected routes.
type Guard struct {
	passwordHash string
	apiToken     string
	sessions     *SessionStore
	attempts     *attemptTracker
	trustedProxy func(ip string) bool // nil = X-Forwarded-For is never trusted
	verify       func(password, hash string) bool
	verifySlots  chan struct{} // limits simultaneous password checks
}

// NewGuard constructs a Guard. If passwordHash is empty, authentication is DISABLED
// and all requests pass through (logged once at startup by the caller).
func NewGuard(passwordHash, apiToken string) *Guard {
	return &Guard{
		passwordHash: strings.TrimSpace(passwordHash),
		apiToken:     strings.TrimSpace(apiToken),
		sessions:     NewSessionStore(defaultSessTTL),
		attempts:     newAttemptTracker(),
		verify:       VerifyPassword,
		verifySlots:  make(chan struct{}, maxVerifications),
	}
}

// WithTrustedProxy sets which peers may state the client IP in X-Forwarded-For.
// Requests from any other peer are throttled by their own address.
func (g *Guard) WithTrustedProxy(fn func(ip string) bool) *Guard {
	g.trustedProxy = fn
	return g
}

// Enabled reports whether authentication is active.
func (g *Guard) Enabled() bool { return g.passwordHash != "" }

// Middleware wraps a handler, requiring a valid session cookie or bearer token.
// Unauthenticated HTML-ish requests are redirected to /login.html; API requests get 401.
func (g *Guard) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !g.Enabled() || g.isAuthenticated(r) {
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
			return
		}
		http.Redirect(w, r, "/login.html", http.StatusFound)
	})
}

func (g *Guard) isAuthenticated(r *http.Request) bool {
	if g.apiToken != "" {
		if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
			tok := strings.TrimPrefix(h, "Bearer ")
			if subtle.ConstantTimeCompare([]byte(tok), []byte(g.apiToken)) == 1 {
				return true
			}
		}
	}
	c, err := r.Cookie(CookieName)
	if err != nil {
		return false
	}
	return g.sessions.Validate(c.Value)
}

// HandleLogin validates the submitted password and issues a session cookie.
// POST body: {"password":"..."}
func (g *Guard) HandleLogin(w http.ResponseWriter, r *http.Request) {
	ip := g.clientIP(r)
	if !g.attempts.allow(ip) {
		writeTooManyAttempts(w)
		return
	}

	var body struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLoginBody)).Decode(&body); err != nil || body.Password == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "password required"})
		return
	}

	if !g.Enabled() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"error": "authentication is not configured on this instance",
		})
		return
	}

	select {
	case g.verifySlots <- struct{}{}:
		defer func() { <-g.verifySlots }()
	case <-time.After(verifyWait):
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "too many logins at once — try again"})
		return
	case <-r.Context().Done():
		return
	}

	// Counted before the check, or simultaneous requests would all get past the limit.
	if !g.attempts.take(ip) {
		writeTooManyAttempts(w)
		return
	}
	if !g.verify(body.Password, g.passwordHash) {
		slog.Warn("login failed", "ip", ip)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return
	}

	g.attempts.reset(ip)
	id, err := g.sessions.Create()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not create session"})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    id,
		Path:     "/",
		HttpOnly: true,
		Secure:   requestIsTLS(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(defaultSessTTL.Seconds()),
	})
	slog.Info("login ok", "ip", ip)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// HandleLogout revokes the current session and clears the cookie.
func (g *Guard) HandleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(CookieName); err == nil {
		g.sessions.Revoke(c.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   requestIsTLS(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// HandleStatus lets the SPA check whether the current request is authenticated.
func (g *Guard) HandleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":       g.Enabled(),
		"authenticated": !g.Enabled() || g.isAuthenticated(r),
	})
}

// ── helpers ─────────────────────────────────────────────────────────────

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeTooManyAttempts(w http.ResponseWriter) {
	writeJSON(w, http.StatusTooManyRequests, map[string]string{
		"error": "too many failed attempts — try again later",
	})
}

func requestIsTLS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// clientIP returns the address used to throttle logins. Behind the trusted proxy it is the
// last X-Forwarded-For entry, the one the proxy itself added; earlier entries come from
// the client and can be forged.
func (g *Guard) clientIP(r *http.Request) string {
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		peer = r.RemoteAddr
	}
	xff := r.Header.Values("X-Forwarded-For")
	if len(xff) == 0 || g.trustedProxy == nil || !g.trustedProxy(peer) {
		return peer
	}
	last := xff[len(xff)-1]
	last = strings.TrimSpace(last[strings.LastIndex(last, ",")+1:])
	if net.ParseIP(last) == nil {
		return peer
	}
	return last
}

// ── login-attempt throttle ──────────────────────────────────────────────

type attemptTracker struct {
	mu      sync.Mutex
	entries map[string]*attemptEntry
}

type attemptEntry struct {
	count     int
	firstSeen time.Time
}

func newAttemptTracker() *attemptTracker {
	return &attemptTracker{entries: make(map[string]*attemptEntry)}
}

func (t *attemptTracker) allow(ip string) bool {
	if ip == "" {
		return true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.entries[ip]
	if !ok {
		return true
	}
	if time.Since(e.firstSeen) > loginWindow {
		delete(t.entries, ip)
		return true
	}
	return e.count < loginMaxTries
}

// take uses up one attempt of ip and reports whether it had any left.
func (t *attemptTracker) take(ip string) bool {
	if ip == "" {
		return true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.entries[ip]
	if !ok || time.Since(e.firstSeen) > loginWindow {
		if len(t.entries) >= maxTrackedLogins {
			maps.DeleteFunc(t.entries, func(_ string, e *attemptEntry) bool { return time.Since(e.firstSeen) > loginWindow })
		}
		t.entries[ip] = &attemptEntry{count: 1, firstSeen: time.Now()}
		return true
	}
	if e.count >= loginMaxTries {
		return false
	}
	e.count++
	return true
}

func (t *attemptTracker) reset(ip string) {
	t.mu.Lock()
	delete(t.entries, ip)
	t.mu.Unlock()
}
