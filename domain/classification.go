package domain

import "strings"

// Verdict is the threat classification of an IP. Stored as text in the database and sent as-is in JSON.
type Verdict string

const (
	VerdictUnknown    Verdict = "UNKNOWN"
	VerdictLegitimate Verdict = "LEGITIMATE"
	VerdictSuspicious Verdict = "SUSPICIOUS"
	VerdictHostile    Verdict = "HOSTILE"
)

// ParseVerdict reads a verdict case-insensitively. Anything else is (VerdictUnknown, false).
func ParseVerdict(s string) (Verdict, bool) {
	v := Verdict(strings.ToUpper(strings.TrimSpace(s)))
	switch v {
	case VerdictUnknown, VerdictLegitimate, VerdictSuspicious, VerdictHostile:
		return v, true
	}
	return VerdictUnknown, false
}

// AllVerdicts lists every verdict, least severe first.
func AllVerdicts() []Verdict {
	return []Verdict{VerdictUnknown, VerdictLegitimate, VerdictSuspicious, VerdictHostile}
}

// MaliciousVerdicts are the verdicts the access map counts as malicious.
func MaliciousVerdicts() []Verdict { return []Verdict{VerdictSuspicious, VerdictHostile} }

// Severity orders verdicts so rules can only raise a classification. Unknown values (incl. "") are -1.
func (v Verdict) Severity() int {
	switch v {
	case VerdictUnknown:
		return 0
	case VerdictLegitimate:
		return 1
	case VerdictSuspicious:
		return 2
	case VerdictHostile:
		return 3
	}
	return -1
}

// VerdictSource tells who decided a verdict.
type VerdictSource string

const (
	VerdictSourceAI    VerdictSource = "AI"
	VerdictSourceRules VerdictSource = "RULES"
)

// Classification is the verdict of an IP on one day and where it came from.
type Classification struct {
	Verdict Verdict
	Source  VerdictSource
}

const (
	RuleMinRequests        = 20  // below this, the error rate says nothing
	RuleErrorRateThreshold = 0.8 // (4xx+5xx)/requests at or above this is SUSPICIOUS
)

// scanPathMarkers: paths that only vulnerability scanners ask for on this setup.
var scanPathMarkers = []string{"/.env", "/.git", "/.aws", "/.ssh", "/wp-admin", "/wp-login.php",
	"/xmlrpc.php", "/phpmyadmin", "/cgi-bin/", "/server-status"}

// IsScanPath reports whether path (query ignored, case-insensitive) is a typical scanner probe.
func IsScanPath(path string) bool {
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	path = strings.ToLower(path)
	for _, m := range scanPathMarkers {
		if strings.Contains(path, m) {
			return true
		}
	}
	return false
}

// RuleSignals are the facts the rules look at, with the totals of the whole day.
type RuleSignals struct {
	Trusted, Blocked, ScanProbe bool
	Requests, Errors            int
}

// ClassifyByRules gives the verdict the rules alone would give.
func ClassifyByRules(s RuleSignals) Verdict {
	switch {
	case s.Trusted:
		return VerdictLegitimate
	case s.Blocked:
		return VerdictHostile
	case s.ScanProbe || highErrorRate(s.Requests, s.Errors):
		return VerdictSuspicious
	}
	return VerdictUnknown
}

func highErrorRate(requests, errors int) bool {
	return requests >= RuleMinRequests && float64(errors)/float64(requests) >= RuleErrorRateThreshold
}

var (
	trustedClassification = Classification{VerdictLegitimate, VerdictSourceRules}
	blockedClassification = Classification{VerdictHostile, VerdictSourceRules}
)

// ResolveByRules returns the day's classification after a traffic cycle.
//
// Precedence: trusted > blocked in the Shield > AI > scan/error rules > UNKNOWN.
// The owner confirmed trusted IPs, and the Shield already treats them as immune.
// A block is an action already taken, so it outranks any AI opinion; an existing
// HOSTILE is kept as is so an AI HOSTILE keeps its source. The AI saw paths,
// user-agents and ASN, so the remaining rules never change its verdict. Rules
// only raise severity during the day.
func ResolveByRules(current Classification, s RuleSignals) Classification {
	switch {
	case s.Trusted:
		return trustedClassification
	case s.Blocked:
		if current.Verdict == VerdictHostile {
			return current
		}
		return blockedClassification
	case current.Source == VerdictSourceAI:
		return current
	}
	if v := ClassifyByRules(s); v.Severity() > current.Verdict.Severity() {
		return Classification{v, VerdictSourceRules}
	}
	return current
}

// ApplyAIVerdict returns the day's classification after an AI verdict.
// UNKNOWN means "not analysed" and changes nothing.
func ApplyAIVerdict(current Classification, v Verdict, trusted, blocked bool) Classification {
	switch {
	case trusted:
		return trustedClassification
	case v == VerdictUnknown:
		return current
	case blocked && v != VerdictHostile:
		return blockedClassification
	}
	return Classification{v, VerdictSourceAI}
}
