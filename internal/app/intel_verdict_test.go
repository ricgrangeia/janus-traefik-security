package app

import (
	"testing"

	"github.com/janus-project/janus/domain"
)

func TestParseIntelResponseVerdicts(t *testing.T) {
	raw := `{"ip_classifications": {"1.1.1.1": {"verdict": "hostile", "reasoning": "scanner"}}, "summary": "s"}`
	profiles := []IPProfile{{IP: "1.1.1.1"}, {IP: "2.2.2.2"}}

	report, err := parseIntelResponse(raw, profiles)
	if err != nil {
		t.Fatalf("parseIntelResponse: %v", err)
	}
	if got := report.TopIPs[0].Classification; got != domain.VerdictHostile {
		t.Errorf("1.1.1.1 = %q, want %q", got, domain.VerdictHostile)
	}
	if got := report.TopIPs[1].Classification; got != domain.VerdictUnknown {
		t.Errorf("2.2.2.2 = %q, want %q", got, domain.VerdictUnknown)
	}
}
