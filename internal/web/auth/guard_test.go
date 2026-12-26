package auth

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const proxyIP = "172.18.0.2"

func login(g *Guard, remote, xff string) int {
	r := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"password":"wrong"}`))
	r.RemoteAddr = remote + ":40000"
	r.Header.Set("X-Forwarded-For", xff)
	w := httptest.NewRecorder()
	g.HandleLogin(w, r)
	return w.Code
}

func newProxyGuard() *Guard {
	// A malformed hash rejects every password without the cost of argon2.
	return NewGuard("x", "").WithTrustedProxy(func(ip string) bool { return ip == proxyIP })
}

func TestLoginThrottleIgnoresForgedForwardedFor(t *testing.T) {
	for name, c := range map[string]struct{ remote, xffFormat string }{
		"direct to the port":     {"203.0.113.5", "10.0.0.%d"},
		"prepended behind proxy": {proxyIP, "10.0.0.%d, 203.0.113.5"},
	} {
		t.Run(name, func(t *testing.T) {
			g := newProxyGuard()
			for i := range loginMaxTries {
				if code := login(g, c.remote, fmt.Sprintf(c.xffFormat, i)); code != http.StatusUnauthorized {
					t.Fatalf("attempt %d: status %d", i, code)
				}
			}
			if code := login(g, c.remote, fmt.Sprintf(c.xffFormat, 99)); code != http.StatusTooManyRequests {
				t.Errorf("changing X-Forwarded-For bypassed the throttle: status %d", code)
			}
		})
	}
}

func TestLoginThrottleSeparatesClientsBehindProxy(t *testing.T) {
	g := newProxyGuard()
	for range loginMaxTries + 1 {
		login(g, proxyIP, "203.0.113.5")
	}
	if code := login(g, proxyIP, "203.0.113.6"); code != http.StatusUnauthorized {
		t.Errorf("another client behind the proxy was locked out: status %d", code)
	}
}

func TestSimultaneousLoginsRespectTheLimits(t *testing.T) {
	g := newProxyGuard()
	var running, peak, checks atomic.Int32
	g.verify = func(_, _ string) bool {
		checks.Add(1)
		n := running.Add(1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		time.Sleep(10 * time.Millisecond)
		running.Add(-1)
		return false
	}

	var wg sync.WaitGroup
	for i := range 80 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			login(g, fmt.Sprintf("203.0.113.%d", i%2), "")
		}()
	}
	wg.Wait()
	if n := checks.Load(); n != 2*loginMaxTries {
		t.Errorf("%d passwords checked for 2 clients, want %d", n, 2*loginMaxTries)
	}
	if p := peak.Load(); p > maxVerifications {
		t.Errorf("%d checks at the same time, want at most %d", p, maxVerifications)
	}
}

func TestLoginRejectsHugeBody(t *testing.T) {
	g := newProxyGuard()
	g.verify = func(_, _ string) bool { t.Error("password checked"); return false }
	r := httptest.NewRequest(http.MethodPost, "/api/login",
		strings.NewReader(`{"password":"`+strings.Repeat("a", maxLoginBody)+`"}`))
	w := httptest.NewRecorder()
	g.HandleLogin(w, r)
	if w.Code != http.StatusBadRequest {
		t.Errorf("status %d, want 400", w.Code)
	}
}

func TestSuccessfulLoginGivesTheAttemptsBack(t *testing.T) {
	g := newProxyGuard()
	g.verify = func(_, _ string) bool { return true }
	for i := range loginMaxTries * 2 {
		if code := login(g, "203.0.113.5", ""); code != http.StatusOK {
			t.Fatalf("login %d: status %d", i, code)
		}
	}
}
