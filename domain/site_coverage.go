package domain

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	quotedText        = "(?:`[^`]*`|\"(?:[^\"\\\\]|\\\\.)*\")"
	quotedTexts       = regexp.MustCompile(quotedText)
	hostRegexpMatcher = regexp.MustCompile(`(?i)(?:^|[^!\w])\s*HostRegexp\(\s*(` + quotedText + `(?:\s*,\s*` + quotedText + `)*)`)
	onlyHosts         = regexp.MustCompile(`(?i)^\s*Host\([^)]*\)\s*$`)
	oldRegexpSyntax   = regexp.MustCompile(`\{[A-Za-z]`) // Traefik v2: {name:pattern}
)

// HasDomain reports whether the rules of the site name any domain. Without one, the site is
// a single router and nobody can tell which others serve the same address.
func (s Site) HasDomain() bool {
	return slices.ContainsFunc(s.Keys, func(k string) bool { return !strings.Contains(k, "@") })
}

// Uncovered returns the routers outside the site that may answer for one of its domains, and
// so let visitors around its options: those with a HostRegexp that matches, or with no domain
// at all. Routers that can never win over the ones of the site are left out.
func (s Site) Uncovered(all []Router) []string {
	if !s.HasDomain() {
		return nil
	}
	var names []string
	for _, r := range all {
		if r.IsRedirect || r.Status == "disabled" || slices.ContainsFunc(s.Routers, func(own Router) bool { return own.Name == r.Name }) {
			continue
		}
		if slices.ContainsFunc(s.Keys, func(host string) bool { return mayServe(r, host) && !s.wins(r, host) }) {
			names = append(names, r.Name)
		}
	}
	slices.Sort(names)
	return names
}

func mayServe(r Router, host string) bool {
	patterns := hostRegexpMatcher.FindAllStringSubmatch(r.Rule, -1)
	if len(patterns) == 0 {
		return slices.Equal(SiteKeys(r.Name, r.Rule), []string{r.Name})
	}
	for _, m := range patterns {
		for _, quoted := range quotedTexts.FindAllString(m[1], -1) {
			pattern, _ := strconv.Unquote(quoted)
			re, err := regexp.Compile("(?i)" + pattern)
			if err != nil || oldRegexpSyntax.MatchString(pattern) || re.MatchString(host) {
				return true // when in doubt, warn
			}
		}
	}
	return false
}

// wins reports whether a router of the site takes every request for host before other does.
// On equal priority the copy that carries the options wins, since it gets one point more.
func (s Site) wins(other Router, host string) bool {
	return slices.ContainsFunc(s.Routers, func(own Router) bool {
		if own.IsRedirect || own.Status == "disabled" || own.HasTLS != other.HasTLS || own.Priority < other.Priority {
			return false
		}
		if !onlyHosts.MatchString(own.Rule) || !slices.Contains(SiteKeys(own.Name, own.Rule), host) {
			return false
		}
		return !slices.ContainsFunc(other.Entrypoints, func(ep string) bool { return !slices.Contains(own.Entrypoints, ep) })
	})
}
