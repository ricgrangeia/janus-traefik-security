package firewall

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/janus-project/janus/domain"
)

func traefikFile(t *testing.T, s *ShieldService) string {
	t.Helper()
	data, err := os.ReadFile(s.middlewarePath)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestTraefikFileFollowsTheBlocklist(t *testing.T) {
	trusted := ""
	s := newTestShield(t).WithImmunity(func(ip string) bool { return ip == trusted })
	if strings.Contains(traefikFile(t, s), "routers:") {
		t.Error("router written with nothing to block")
	}
	_ = s.BlockIP("203.0.113.7")
	_ = s.BlockIP("2001:DB8::1")
	if _, _, err := s.BlockIPAuto("203.0.113.8"); err != nil {
		t.Fatal(err)
	}
	const all = "rule: \"ClientIP(`2001:db8::1`) || ClientIP(`203.0.113.7`) || ClientIP(`203.0.113.8`)\"\n"
	if got := traefikFile(t, s); !strings.Contains(got, all) || !strings.Contains(got, "janus-gate:") {
		t.Errorf("file:\n%s", got)
	}

	trusted = "2001:db8::1"
	s.SyncTraefikFile()
	if strings.Contains(traefikFile(t, s), trusted) {
		t.Error("trusted IP still refused")
	}

	past := time.Now().Add(-time.Minute)
	s.blocked["203.0.113.8"].ExpiresAt = &past
	s.PurgeExpired()
	_ = s.UnblockIP("203.0.113.7", domain.ShieldOriginManual)
	trusted = "nobody"
	_ = s.UnblockIP("2001:db8::1", domain.ShieldOriginManual)
	if got := traefikFile(t, s); strings.Contains(got, "ClientIP") || strings.Contains(got, "janus-deny") {
		t.Errorf("nothing blocked, file:\n%s", got)
	}
}

func TestTraefikFileIsRepaired(t *testing.T) {
	s := newTestShield(t)
	_ = s.BlockIP("203.0.113.7")
	want := traefikFile(t, s)
	for _, damage := range []func() error{
		func() error { return os.Remove(s.middlewarePath) },
		func() error { return os.WriteFile(s.middlewarePath, []byte("http: ["), 0o644) },
	} {
		if err := damage(); err != nil {
			t.Fatal(err)
		}
		s.SyncTraefikFile()
		if traefikFile(t, s) != want {
			t.Error("file not repaired")
		}
	}
	if got := traefikFile(t, s.WithBlockEntryPoints(nil)); strings.Contains(got, "ClientIP") {
		t.Errorf("blocking in Traefik is off, file:\n%s", got)
	}
}
