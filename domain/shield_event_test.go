package domain

import "testing"

// The origins of blocks are also written to the Shield state JSON, so their values must not change.
func TestShieldOriginMatchesStateJSON(t *testing.T) {
	if ShieldOriginManual != "manual" || ShieldOriginAuto != "auto" {
		t.Errorf("origins = %q/%q, want manual/auto", ShieldOriginManual, ShieldOriginAuto)
	}
}
