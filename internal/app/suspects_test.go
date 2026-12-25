package app

import (
	"path/filepath"
	"testing"

	"github.com/janus-project/janus/domain"
	"github.com/janus-project/janus/internal/infrastructure/firewall"
	"github.com/janus-project/janus/internal/infrastructure/logs"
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
