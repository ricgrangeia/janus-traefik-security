package firewall

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/janus-project/janus/domain"
)

func newTestShield(t *testing.T) *ShieldService {
	t.Helper()
	dir := t.TempDir()
	return NewShieldService(
		filepath.Join(dir, "middleware.yaml"),
		filepath.Join(dir, "state.json"),
		"http://janus:9090",
	)
}

func TestBlockUnblock(t *testing.T) {
	s := newTestShield(t)
	if err := s.BlockIP("1.2.3.4"); err != nil {
		t.Fatalf("block: %v", err)
	}
	if !s.IsBlocked("1.2.3.4") {
		t.Fatal("expected blocked")
	}
	if err := s.UnblockIP("1.2.3.4", domain.ShieldOriginManual); err != nil {
		t.Fatalf("unblock: %v", err)
	}
	if s.IsBlocked("1.2.3.4") {
		t.Fatal("expected unblocked")
	}
}

func TestBlockIdempotent(t *testing.T) {
	s := newTestShield(t)
	_ = s.BlockIP("9.9.9.9")
	_ = s.BlockIP("9.9.9.9")
	if got := s.ListBlocked(); len(got) != 1 {
		t.Fatalf("want 1 blocked, got %d", len(got))
	}
}

func TestBlockRejectsInvalid(t *testing.T) {
	s := newTestShield(t)
	if err := s.BlockIP("not-an-ip"); err == nil {
		t.Fatal("expected error for invalid IP")
	}
}

func TestImmunityPreventsBlock(t *testing.T) {
	s := newTestShield(t).WithImmunity(func(ip string) bool { return ip == "10.0.0.1" })
	if err := s.BlockIP("10.0.0.1"); err == nil {
		t.Fatal("expected immunity to reject block")
	}
	if s.IsBlocked("10.0.0.1") {
		t.Fatal("immune IP should not be blocked")
	}
}

func TestImmunityOverridesExistingBlock(t *testing.T) {
	// Block first, then add immunity — IsBlocked must return false so hot path doesn't lock out.
	s := newTestShield(t)
	_ = s.BlockIP("10.0.0.2")
	s.WithImmunity(func(ip string) bool { return ip == "10.0.0.2" })
	if s.IsBlocked("10.0.0.2") {
		t.Fatal("newly-immune IP must be treated as unblocked on hot path")
	}
}

func TestAdminWhitelistAddRemove(t *testing.T) {
	s := newTestShield(t)
	if err := s.AddAdminIP("192.168.1.10"); err != nil {
		t.Fatalf("add: %v", err)
	}
	if got := s.GetAdminWhitelist(); len(got) != 1 || got[0] != "192.168.1.10" {
		t.Fatalf("whitelist: %v", got)
	}
	if err := s.RemoveAdminIP("192.168.1.10"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if got := s.GetAdminWhitelist(); len(got) != 0 {
		t.Fatalf("expected empty, got %v", got)
	}
}

func TestStatePersistsAcrossInstances(t *testing.T) {
	dir := t.TempDir()
	mw := filepath.Join(dir, "mw.yaml")
	st := filepath.Join(dir, "st.json")

	s1 := NewShieldService(mw, st, "http://janus:9090")
	_ = s1.BlockIP("5.5.5.5")
	_ = s1.AddAdminIP("6.6.6.6")

	s2 := NewShieldService(mw, st, "http://janus:9090")
	if !s2.IsBlocked("5.5.5.5") {
		t.Fatal("blocked IP not persisted")
	}
	if got := s2.GetAdminWhitelist(); len(got) != 1 || got[0] != "6.6.6.6" {
		t.Fatalf("admin whitelist not persisted: %v", got)
	}
}

// recordEvents attaches a listener that appends every Shield event to the returned slice.
func recordEvents(s *ShieldService) *[]domain.ShieldEvent {
	var events []domain.ShieldEvent
	s.WithEventListener(func(e domain.ShieldEvent) { events = append(events, e) })
	return &events
}

func assertEvents(t *testing.T, got []domain.ShieldEvent, want ...domain.ShieldEvent) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d events %+v, want %d %+v", len(got), got, len(want), want)
	}
	for i, w := range want {
		g := got[i]
		if g.IP != w.IP || g.Action != w.Action || g.Origin != w.Origin || g.DurationMin != w.DurationMin || g.At.IsZero() {
			t.Errorf("event %d = %+v, want %+v with a time", i, g, w)
		}
	}
}

func TestEventsOfBlocksAndUnblocks(t *testing.T) {
	s := newTestShield(t)
	events := recordEvents(s)

	if err := s.BlockIP("1.2.3.4"); err != nil {
		t.Fatalf("block: %v", err)
	}
	assertEvents(t, *events, domain.ShieldEvent{IP: "1.2.3.4", Action: domain.ShieldActionBlock, Origin: domain.ShieldOriginManual})

	_ = s.BlockIP("1.2.3.4")
	assertEvents(t, *events, (*events)[0])

	if _, _, err := s.BlockIPAuto("5.6.7.8"); err != nil {
		t.Fatalf("auto block: %v", err)
	}
	if err := s.UnblockIP("1.2.3.4", domain.ShieldOriginManual); err != nil {
		t.Fatalf("unblock: %v", err)
	}
	if err := s.UnblockIP("5.6.7.8", domain.ShieldOriginAIReview); err != nil {
		t.Fatalf("unblock: %v", err)
	}
	assertEvents(t, *events,
		domain.ShieldEvent{IP: "1.2.3.4", Action: domain.ShieldActionBlock, Origin: domain.ShieldOriginManual},
		domain.ShieldEvent{IP: "5.6.7.8", Action: domain.ShieldActionBlock, Origin: domain.ShieldOriginAuto, DurationMin: 30},
		domain.ShieldEvent{IP: "1.2.3.4", Action: domain.ShieldActionUnblock, Origin: domain.ShieldOriginManual},
		domain.ShieldEvent{IP: "5.6.7.8", Action: domain.ShieldActionUnblock, Origin: domain.ShieldOriginAIReview},
	)
}

func TestNoEventWithoutChange(t *testing.T) {
	s := newTestShield(t).WithImmunity(func(ip string) bool { return ip == "10.0.0.1" })
	events := recordEvents(s)

	_ = s.UnblockIP("9.9.9.9", domain.ShieldOriginManual)
	_ = s.BlockIP("10.0.0.1")
	_, _, _ = s.BlockIPAuto("10.0.0.1")
	_ = s.BlockIP("not-an-ip")
	assertEvents(t, *events)
}

func TestPurgeExpiredEmitsExpiryEvent(t *testing.T) {
	s := newTestShield(t)
	events := recordEvents(s)
	past := time.Now().Add(-time.Minute)
	s.blocked["7.7.7.7"] = &BlockedEntry{IP: "7.7.7.7", BlockedAt: past.Add(-time.Hour), ExpiresAt: &past, DurationMin: 60}

	if got := s.PurgeExpired(); len(got) != 1 || got[0] != "7.7.7.7" {
		t.Fatalf("PurgeExpired = %v, want [7.7.7.7]", got)
	}
	assertEvents(t, *events, domain.ShieldEvent{IP: "7.7.7.7", Action: domain.ShieldActionUnblock, Origin: domain.ShieldOriginExpiry})
}

func TestWasBlockedAt(t *testing.T) {
	dir := t.TempDir()
	s := NewShieldService(filepath.Join(dir, "mw.yaml"), filepath.Join(dir, "state.json"), "http://janus:9090")
	if _, _, err := s.BlockIPAuto("5.6.7.8"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if !s.WasBlockedAt("5.6.7.8", now) {
		t.Error("not blocked now")
	}
	if s.WasBlockedAt("5.6.7.8", now.Add(-time.Hour)) || s.WasBlockedAt("5.6.7.8", now.Add(time.Hour)) || s.WasBlockedAt("5.6.7.9", now) {
		t.Error("reported as blocked outside the block")
	}
}

func TestManualBlockMakesAutomaticOnePermanent(t *testing.T) {
	s := newTestShield(t)
	if _, _, err := s.BlockIPAuto("5.6.7.8"); err != nil {
		t.Fatal(err)
	}
	started := s.ListBlockedDetailed()[0].BlockedAt
	if err := s.BlockIP("5.6.7.8"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.BlockIPAuto("5.6.7.8"); err != nil { // must not shorten it
		t.Fatal(err)
	}
	e := s.ListBlockedDetailed()[0]
	if !e.IsPermanent() || e.Source != string(domain.ShieldOriginManual) || !e.BlockedAt.Equal(started) {
		t.Errorf("entry = %+v, want a permanent manual block with the same start", e)
	}
}

func TestAutoBlockRefusesInternalIPs(t *testing.T) {
	s := newTestShield(t)
	if _, _, err := s.BlockIPAuto("172.18.0.1"); err == nil || s.IsBlocked("172.18.0.1") {
		t.Error("the Docker gateway was blocked automatically")
	}
	if err := s.BlockIP("172.18.0.1"); err != nil || !s.IsBlocked("172.18.0.1") {
		t.Errorf("a person must still be able to block it: %v", err)
	}
}

func TestIPv6SpellingsAreTheSameAddress(t *testing.T) {
	s := newTestShield(t)
	if err := s.BlockIP("2001:DB8::1"); err != nil {
		t.Fatal(err)
	}
	if !s.IsBlocked("2001:db8::1") || !s.IsBlocked("2001:db8:0:0:0:0:0:1") {
		t.Error("block does not match another spelling")
	}
	if err := s.UnblockIP("2001:db8:0::1", domain.ShieldOriginManual); err != nil || s.IsBlocked("2001:DB8::1") {
		t.Errorf("unblock did not match: %v", err)
	}
}

func TestStoredIPv6IsNormalizedOnLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	state := `{"blocked":[{"ip":"2001:DB8::1","blocked_at":"2026-12-01T00:00:00Z"}],"admin_list":[]}`
	if err := os.WriteFile(path, []byte(state), 0o644); err != nil {
		t.Fatal(err)
	}
	if s := NewShieldService("", path, "http://janus:9090"); !s.IsBlocked("2001:db8::1") {
		t.Error("a block stored by an earlier version was lost")
	}
}
