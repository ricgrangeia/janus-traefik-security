package aibots

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/janus-project/janus/domain"
)

func TestCheck(t *testing.T) {
	body, status, calls := `{"prefixes":[{"ipv4Prefix":"9.9.9.0/24"},{"ipv4Prefix":"8.8.8.8"},{"ipv6Prefix":"2a00:1::/32"}]}`, 200, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	defer srv.Close()
	now := time.Now()
	r := NewRanges()
	r.now = func() time.Time { return now }
	bot := domain.AIBot{Name: "GPTBot", RangesURL: srv.URL}
	check := func(b domain.AIBot, ip string, want domain.AIBotCheck) {
		t.Helper()
		if got := r.Check(context.Background(), b, ip); got != want {
			t.Errorf("Check(%s) = %q, want %q", ip, got, want)
		}
	}

	check(domain.AIBot{Name: "Bytespider"}, "9.9.9.1", domain.AIBotUnchecked)
	check(bot, "172.17.0.1", domain.AIBotUnchecked)
	check(bot, "104.16.0.1", domain.AIBotUnchecked) // Cloudflare
	if calls != 0 {
		t.Errorf("fetched %d times without need", calls)
	}
	check(bot, "9.9.9.1", domain.AIBotConfirmed)
	check(bot, "8.8.8.8", domain.AIBotConfirmed)
	check(bot, "8.8.8.9", domain.AIBotNotListed)
	check(bot, "2a00:1::5", domain.AIBotConfirmed)
	if calls != 1 {
		t.Errorf("fetched %d times, want 1", calls)
	}

	// A failed refresh keeps the last list and is not repeated at once.
	status, now = 500, now.Add(refreshAfter+time.Minute)
	check(bot, "9.9.9.1", domain.AIBotConfirmed)
	check(bot, "9.9.9.2", domain.AIBotConfirmed)
	if calls != 2 {
		t.Errorf("fetched %d times, want 2", calls)
	}
}

func TestCheckWithoutAUsableList(t *testing.T) {
	for _, body := range []string{`<html>`, `{}`, `{"prefixes":[]}`, `{"prefixes":[{"ipv4Prefix":"9.9.9.0/24"},{"ipv4Prefix":"x"}]}`} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(body)) }))
		if got := NewRanges().Check(context.Background(), domain.AIBot{RangesURL: srv.URL}, "8.8.8.8"); got != domain.AIBotUnchecked {
			t.Errorf("%s: %q, want no answer", body, got)
		}
		srv.Close()
	}
}
