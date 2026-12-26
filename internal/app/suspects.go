package app

import (
	"slices"

	"github.com/janus-project/janus/domain"
	"github.com/janus-project/janus/internal/infrastructure/logs"
)

const (
	suspectScanIPs = 200 // most active IPs examined
	maxSuspects    = 10  // keeps the AI prompt short
)

// FindSuspects picks from stats (most active first) the IPs that match rule,
// skipping those for which exempt returns true.
func FindSuspects(stats []logs.IPStats, rule domain.SuspectRule, exempt func(ip string) bool) []domain.SuspectIP {
	var out []domain.SuspectIP
	for _, st := range stats {
		s := domain.SuspectIP{IP: st.IP, Hits: st.Total, ErrorRate: st.ErrorRate, TopRouter: st.TopRouter}
		if !rule.Matches(s) || exempt(st.IP) {
			continue
		}
		out = append(out, s)
		if len(out) == maxSuspects {
			break
		}
	}
	return out
}

// SuspectSource returns a function that looks up the current suspects in the access log.
func SuspectSource(analyzer *logs.TrafficAnalyzer, rule domain.SuspectRule, exempt func(ip string) bool) func() []domain.SuspectIP {
	return func() []domain.SuspectIP {
		return FindSuspects(analyzer.TopIPs(suspectScanIPs), rule, exempt)
	}
}

// hasNewSuspect reports whether current has an IP that is not in previous.
func hasNewSuspect(previous, current []domain.SuspectIP) bool {
	return slices.ContainsFunc(current, func(c domain.SuspectIP) bool {
		return !containsIP(previous, c.IP)
	})
}

// stillPresent returns the previous suspects that are also in current.
func stillPresent(previous, current []domain.SuspectIP) []domain.SuspectIP {
	var out []domain.SuspectIP
	for _, p := range previous {
		if containsIP(current, p.IP) {
			out = append(out, p)
		}
	}
	return out
}

func containsIP(suspects []domain.SuspectIP, ip string) bool {
	return slices.ContainsFunc(suspects, func(s domain.SuspectIP) bool { return s.IP == ip })
}
