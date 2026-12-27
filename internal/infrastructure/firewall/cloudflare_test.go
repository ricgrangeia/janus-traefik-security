package firewall

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/janus-project/janus/domain"
)

func TestCloudflareIsOnlyBlockedByHand(t *testing.T) {
	dir := t.TempDir()
	open := func() *ShieldService {
		return NewShieldService(filepath.Join(dir, "mw.yaml"), filepath.Join(dir, "state.json"), "http://janus:9090")
	}
	const auto, manual = "172.71.0.9", "104.16.1.1"
	s := open()
	if _, _, err := s.BlockIPAuto(auto); err == nil || s.IsBlocked(auto) {
		t.Error("a Cloudflare address was blocked automatically")
	}
	if err := s.BlockIP(manual); err != nil {
		t.Errorf("manual block refused: %v", err)
	}

	// An automatic block stored by an older version does not come back.
	if err := s.blockInternal(auto, domain.ShieldOriginAuto, int(time.Hour/time.Minute)); err != nil {
		t.Fatal(err)
	}
	if s = open(); s.IsBlocked(auto) || !s.IsBlocked(manual) {
		t.Errorf("after a restart: automatic %v, manual %v", s.IsBlocked(auto), s.IsBlocked(manual))
	}
}
