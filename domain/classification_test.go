package domain

import (
	"slices"
	"testing"
)

func TestParseVerdict(t *testing.T) {
	cases := []struct {
		in     string
		want   Verdict
		wantOK bool
	}{
		{"hostile", VerdictHostile, true},
		{" SUSPICIOUS ", VerdictSuspicious, true},
		{"LEGITIMATE", VerdictLegitimate, true},
		{"UNKNOWN", VerdictUnknown, true},
		{"bad", VerdictUnknown, false},
		{"", VerdictUnknown, false},
	}
	for _, c := range cases {
		got, ok := ParseVerdict(c.in)
		if got != c.want || ok != c.wantOK {
			t.Errorf("ParseVerdict(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.wantOK)
		}
	}
}

func TestIsScanPath(t *testing.T) {
	cases := map[string]bool{
		"/.env":         true,
		"/.env?x=1":     true,
		"/app/.env":     true,
		"/.git/config":  true,
		"/WP-ADMIN/":    true,
		"/wp-login.php": true,
		"/":             false,
		"/api/users":    false,
		"/environment":  false,
	}
	for path, want := range cases {
		if got := IsScanPath(path); got != want {
			t.Errorf("IsScanPath(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestClassifyByRules(t *testing.T) {
	cases := []struct {
		name string
		in   RuleSignals
		want Verdict
	}{
		{"trusted beats block and scan", RuleSignals{Trusted: true, Blocked: true, ScanProbe: true}, VerdictLegitimate},
		{"blocked", RuleSignals{Blocked: true, Requests: 1}, VerdictHostile},
		{"scan with one request", RuleSignals{ScanProbe: true, Requests: 1}, VerdictSuspicious},
		{"19 requests all errors", RuleSignals{Requests: 19, Errors: 19}, VerdictUnknown},
		{"20 requests 16 errors", RuleSignals{Requests: 20, Errors: 16}, VerdictSuspicious},
		{"20 requests 15 errors", RuleSignals{Requests: 20, Errors: 15}, VerdictUnknown},
	}
	for _, c := range cases {
		if got := ClassifyByRules(c.in); got != c.want {
			t.Errorf("%s: ClassifyByRules = %q, want %q", c.name, got, c.want)
		}
	}
}

var (
	rulesSuspicious = Classification{VerdictSuspicious, VerdictSourceRules}
	rulesHostile    = Classification{VerdictHostile, VerdictSourceRules}
	rulesLegitimate = Classification{VerdictLegitimate, VerdictSourceRules}
	aiLegitimate    = Classification{VerdictLegitimate, VerdictSourceAI}
	aiSuspicious    = Classification{VerdictSuspicious, VerdictSourceAI}
	aiHostile       = Classification{VerdictHostile, VerdictSourceAI}
)

func TestResolveByRules(t *testing.T) {
	cases := []struct {
		name    string
		current Classification
		in      RuleSignals
		want    Classification
	}{
		{"empty and nothing", Classification{}, RuleSignals{Requests: 1}, Classification{VerdictUnknown, VerdictSourceRules}},
		{"never lowers", rulesSuspicious, RuleSignals{Requests: 1}, rulesSuspicious},
		{"block raises", rulesSuspicious, RuleSignals{Blocked: true}, rulesHostile},
		{"rules keep AI", aiLegitimate, RuleSignals{ScanProbe: true}, aiLegitimate},
		{"block beats AI", aiLegitimate, RuleSignals{Blocked: true}, rulesHostile},
		{"block keeps AI hostile", aiHostile, RuleSignals{Blocked: true}, aiHostile},
		{"trusted beats AI", aiHostile, RuleSignals{Trusted: true}, rulesLegitimate},
	}
	for _, c := range cases {
		if got := ResolveByRules(c.current, c.in); got != c.want {
			t.Errorf("%s: ResolveByRules = %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestApplyAIVerdict(t *testing.T) {
	cases := []struct {
		name             string
		current          Classification
		v                Verdict
		trusted, blocked bool
		want             Classification
	}{
		{"AI may lower rules", rulesSuspicious, VerdictLegitimate, false, false, aiLegitimate},
		{"AI revises itself", aiHostile, VerdictSuspicious, false, false, aiSuspicious},
		{"UNKNOWN keeps current", rulesSuspicious, VerdictUnknown, false, false, rulesSuspicious},
		{"trusted wins", rulesSuspicious, VerdictHostile, true, false, rulesLegitimate},
		{"blocked beats AI", rulesHostile, VerdictLegitimate, false, true, rulesHostile},
		{"blocked and AI hostile", rulesHostile, VerdictHostile, false, true, aiHostile},
	}
	for _, c := range cases {
		if got := ApplyAIVerdict(c.current, c.v, c.trusted, c.blocked); got != c.want {
			t.Errorf("%s: ApplyAIVerdict = %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestMaliciousVerdictsAreSuspiciousOrWorse(t *testing.T) {
	var want []Verdict
	for _, v := range AllVerdicts() {
		if v.Severity() >= VerdictSuspicious.Severity() {
			want = append(want, v)
		}
	}
	got := MaliciousVerdicts()
	if len(got) != len(want) {
		t.Fatalf("MaliciousVerdicts = %v, want %v", got, want)
	}
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("MaliciousVerdicts = %v, missing %q", got, w)
		}
	}
}
