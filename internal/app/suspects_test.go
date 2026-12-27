package app

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/janus-project/janus/domain"
	"github.com/janus-project/janus/internal/infrastructure/firewall"
	"github.com/janus-project/janus/internal/infrastructure/logs"
	"github.com/janus-project/janus/internal/infrastructure/telegram"
	traefikinfra "github.com/janus-project/janus/internal/infrastructure/traefik"
	"github.com/janus-project/janus/internal/pulse"
	"github.com/janus-project/janus/internal/security"
)

func TestFindSuspects(t *testing.T) {
	stats := []logs.IPStats{
		{IP: "198.51.100.1", Total: 500, ErrorRate: 0.95, TopRouter: "app@docker"},
		{IP: "198.51.100.2", Total: 400, ErrorRate: 0.10}, // healthy traffic
		{IP: "198.51.100.3", Total: 300, ErrorRate: 1},    // exempt
		{IP: "198.51.100.4", Total: 5, ErrorRate: 1},      // too few requests
	}
	rule := domain.SuspectRule{MinHits: 20, MinErrorRate: 0.8}
	got := FindSuspects(stats, rule, func(ip string) bool { return ip == "198.51.100.3" })
	if len(got) != 1 || got[0].IP != "198.51.100.1" || got[0].Hits != 500 || got[0].TopRouter != "app@docker" {
		t.Fatalf("suspects = %+v, want only 198.51.100.1", got)
	}
}

func newTestShield(t *testing.T) *firewall.ShieldService {
	t.Helper()
	dir := t.TempDir()
	return firewall.NewShieldService(filepath.Join(dir, "mw.yaml"), filepath.Join(dir, "state.json"), "http://janus:9090")
}

func TestAuditAutoBlockWithoutTelegram(t *testing.T) {
	shield := newTestShield(t)
	w := (&AIAuditWorker{threatSeverityMin: 8}).WithShield(shield, 10)
	insights := &domain.AIInsights{Severity: 9, AggressivityAlerts: []domain.AggressivityAlert{
		{Assessment: "bot_scan", SuspectedIP: "198.51.100.1"},
		{Assessment: "bad_code", SuspectedIP: "198.51.100.2"},
	}}

	w.fireThreatAlerts(insights)
	if shield.IsBlocked("198.51.100.1") {
		t.Fatal("blocked below the severity threshold")
	}
	insights.Severity = 10
	w.fireThreatAlerts(insights)
	if !shield.IsBlocked("198.51.100.1") {
		t.Error("bot_scan at critical severity was not blocked without Telegram")
	}
	if shield.IsBlocked("198.51.100.2") {
		t.Error("only bot_scan alerts may block")
	}
}

func TestAuditDoesNotAnnounceExistingBlock(t *testing.T) {
	shield := newTestShield(t)
	if err := shield.BlockIP("198.51.100.1"); err != nil {
		t.Fatal(err)
	}
	notifier := &fakeThreatNotifier{}
	w := (&AIAuditWorker{threatSeverityMin: 8, notifier: notifier}).WithShield(shield, 10)
	w.fireThreatAlerts(&domain.AIInsights{Severity: 10, AggressivityAlerts: []domain.AggressivityAlert{
		{Assessment: "bot_scan", SuspectedIP: "198.51.100.1"},
		{Assessment: "bot_scan", SuspectedIP: "198.51.100.2"},
		{Assessment: "bot_scan", SuspectedIP: "198.51.100.2"},
	}})
	if len(notifier.blocked) != 1 || notifier.blocked[0] != "198.51.100.2" {
		t.Errorf("announced = %v, want only the one new block", notifier.blocked)
	}
}

type fakeThreatNotifier struct{ blocked []string }

func (f *fakeThreatNotifier) Enabled() bool                                { return true }
func (f *fakeThreatNotifier) SendThreatAlert(_, _, _, _ string) error      { return nil }
func (f *fakeThreatNotifier) SendUnblockAlert(telegram.UnblockAlert) error { return nil }
func (f *fakeThreatNotifier) SendAutoBlockAlert(a telegram.AutoBlockAlert) error {
	f.blocked = append(f.blocked, a.IP)
	return nil
}

// countingAnalyst counts the AI calls.
type countingAnalyst struct{ calls int }

func (c *countingAnalyst) Analyze(r domain.AuditReport, _ domain.NetworkSnapshot) (domain.AuditReport, error) {
	c.calls++
	r.AIInsights = &domain.AIInsights{}
	return r, nil
}

func TestNewSuspectTriggersAnalysis(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("{}"))
	}))
	defer srv.Close()

	var suspects []domain.SuspectIP
	analyst := &countingAnalyst{}
	w := NewAIAuditWorker(traefikinfra.NewClient(srv.URL), security.NewAuditor(), analyst, pulse.NewMonitor(0.1), time.Minute, "").
		WithSuspects(func() []domain.SuspectIP { return suspects })

	for _, step := range []struct {
		name  string
		ips   []string
		calls int
	}{
		{"first cycle", nil, 1},
		{"nothing changed", nil, 1},
		{"new attacker", []string{"198.51.100.1"}, 2},
		{"same attacker", []string{"198.51.100.1"}, 2},
		{"attacker gone", nil, 2},
		{"attacker returns", []string{"198.51.100.1"}, 3},
	} {
		suspects = nil
		for _, ip := range step.ips {
			suspects = append(suspects, domain.SuspectIP{IP: ip})
		}
		w.runOnce()
		if analyst.calls != step.calls {
			t.Fatalf("%s: %d AI calls, want %d", step.name, analyst.calls, step.calls)
		}
	}
}

// blockingAnalyst blocks the first suspect, as a severity 10 analysis does.
type blockingAnalyst struct{ calls int }

func (b *blockingAnalyst) Analyze(r domain.AuditReport, s domain.NetworkSnapshot) (domain.AuditReport, error) {
	b.calls++
	r.AIInsights = &domain.AIInsights{Severity: 10}
	if len(s.Suspects) > 0 {
		r.AIInsights.AggressivityAlerts = []domain.AggressivityAlert{{Assessment: "bot_scan", SuspectedIP: s.Suspects[0].IP}}
	}
	return r, nil
}

// The block starts and ends between two cycles, so no cycle sees the attacker away.
func TestAttackerIsBlockedAgainAfterShortBlock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("{}"))
	}))
	defer srv.Close()

	const ip = "198.51.100.1"
	shield := newTestShield(t)
	analyst := &blockingAnalyst{}
	w := NewAIAuditWorker(traefikinfra.NewClient(srv.URL), security.NewAuditor(), analyst, pulse.NewMonitor(0.1), time.Hour, "").
		WithShield(shield, 10).
		WithSuspects(func() []domain.SuspectIP { return []domain.SuspectIP{{IP: ip}} })

	w.runOnce()
	if !shield.IsBlocked(ip) {
		t.Fatal("attacker not blocked the first time")
	}
	if err := shield.UnblockIP(ip, domain.ShieldOriginManual); err != nil {
		t.Fatal(err)
	}
	w.runOnce()
	if !shield.IsBlocked(ip) {
		t.Errorf("returning attacker not blocked again (%d AI calls)", analyst.calls)
	}
}

// flakyAnalyst fails when there are suspects, as a reply that is too long does.
type flakyAnalyst struct{ calls int }

func (f *flakyAnalyst) Analyze(r domain.AuditReport, s domain.NetworkSnapshot) (domain.AuditReport, error) {
	f.calls++
	r.AIInsights = &domain.AIInsights{Fallback: len(s.Suspects) > 0}
	if r.AIInsights.Fallback {
		return r, errors.New("cut short")
	}
	return r, nil
}

func TestFailedAnalysisIsNotKeptAsTheLatest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("{}"))
	}))
	defer srv.Close()

	var suspects []domain.SuspectIP
	analyst := &flakyAnalyst{}
	w := NewAIAuditWorker(traefikinfra.NewClient(srv.URL), security.NewAuditor(), analyst, pulse.NewMonitor(0.1), time.Minute, "").
		WithSuspects(func() []domain.SuspectIP { return suspects })

	w.runOnce()
	suspects = []domain.SuspectIP{{IP: "198.51.100.1"}}
	w.runOnce()
	if !w.LatestInsights().Fallback {
		t.Fatal("the failure is not shown")
	}
	suspects = nil
	w.runOnce()
	if w.LatestInsights().Fallback || analyst.calls != 3 {
		t.Errorf("still showing the failure after %d AI calls", analyst.calls)
	}
}
