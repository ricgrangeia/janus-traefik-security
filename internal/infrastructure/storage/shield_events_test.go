package storage

import (
	"testing"
	"time"

	"github.com/janus-project/janus/domain"
)

func mustAddShieldEvent(t *testing.T, r *SQLiteRepository, e domain.ShieldEvent) {
	t.Helper()
	if err := r.AddShieldEvent(e); err != nil {
		t.Fatalf("AddShieldEvent: %v", err)
	}
}

func TestShieldEventsNewestFirstInPeriod(t *testing.T) {
	r, _ := newTestRepo(t)
	at := func(n int) time.Time { return daysBefore(n).Add(10 * time.Hour) }
	old := domain.ShieldEvent{IP: "A", Action: domain.ShieldActionBlock, Origin: domain.ShieldOriginManual, At: at(100)}
	block := domain.ShieldEvent{IP: "A", Action: domain.ShieldActionBlock, Origin: domain.ShieldOriginAuto, DurationMin: 30, At: at(3)}
	unblock := domain.ShieldEvent{IP: "A", Action: domain.ShieldActionUnblock, Origin: domain.ShieldOriginExpiry, At: at(0)}
	other := domain.ShieldEvent{IP: "B", Action: domain.ShieldActionBlock, Origin: domain.ShieldOriginManual, At: at(0)}
	for _, e := range []domain.ShieldEvent{old, block, unblock, other} {
		mustAddShieldEvent(t, r, e)
	}

	got, err := r.ShieldEvents("A", daysBefore(89), domain.IPHistoryMaxShieldEvents)
	if err != nil {
		t.Fatalf("ShieldEvents: %v", err)
	}
	want := []domain.ShieldEvent{unblock, block}
	if len(got) != len(want) {
		t.Fatalf("got %d events, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		g := got[i]
		if g.IP != w.IP || g.Action != w.Action || g.Origin != w.Origin || g.DurationMin != w.DurationMin || !g.At.Equal(w.At) {
			t.Errorf("event %d = %+v, want %+v", i, g, w)
		}
	}

	got, err = r.ShieldEvents("A", daysBefore(89), 1)
	if err != nil || len(got) != 1 || got[0].Action != domain.ShieldActionUnblock {
		t.Errorf("limit 1 = %+v, %v; want only the newest event", got, err)
	}
}

func TestShieldEventsStoresCanonicalIP(t *testing.T) {
	r, _ := newTestRepo(t)
	mustAddShieldEvent(t, r, domain.ShieldEvent{IP: "2001:DB8::1", Action: domain.ShieldActionBlock, Origin: domain.ShieldOriginManual, At: daysBefore(0)})
	mustAddShieldEvent(t, r, domain.ShieldEvent{IP: "::ffff:1.2.3.4", Action: domain.ShieldActionBlock, Origin: domain.ShieldOriginManual, At: daysBefore(0)})

	for _, raw := range []string{"2001:DB8::1", "::ffff:1.2.3.4"} {
		ip, _ := domain.ParseIPAddress(raw)
		got, err := r.ShieldEvents(ip, daysBefore(1), domain.IPHistoryMaxShieldEvents)
		if err != nil || len(got) != 1 || got[0].IP != ip {
			t.Errorf("ShieldEvents(%q) = %+v, %v; want one event stored as %q", ip, got, err, ip)
		}
	}
}
