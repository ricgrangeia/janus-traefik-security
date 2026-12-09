package domain

import (
	"errors"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"
)

// AccessDetailKind is what a daily detail counts per IP. Stored as text in the database.
type AccessDetailKind string

const (
	AccessDetailPath      AccessDetailKind = "path"
	AccessDetailUserAgent AccessDetailKind = "user_agent"
)

const (
	MaxDailyPathsPerIP      = 32
	MaxDailyUserAgentsPerIP = 8
	MaxStoredPathLen        = 200 // bytes
	MaxUserAgentLen         = 120 // bytes; long UAs would only blow up memory and storage
	IPHistoryTopKeys        = 5
)

// MaxPerDay is how many distinct values of this kind are kept per (day, IP); later new values are ignored.
func (k AccessDetailKind) MaxPerDay() int {
	switch k {
	case AccessDetailPath:
		return MaxDailyPathsPerIP
	case AccessDetailUserAgent:
		return MaxDailyUserAgentsPerIP
	}
	return 0
}

// NormalizePath drops the query string and truncates the path to MaxStoredPathLen bytes.
func NormalizePath(p string) string {
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	return truncateUTF8(p, MaxStoredPathLen)
}

// TruncateUserAgent truncates a user agent to MaxUserAgentLen bytes.
func TruncateUserAgent(ua string) string {
	return truncateUTF8(ua, MaxUserAgentLen)
}

// truncateUTF8 cuts s to at most n bytes without splitting a multi-byte character.
func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// ParseIPAddress accepts an IPv4 or IPv6 address without zone and returns its canonical form.
func ParseIPAddress(s string) (string, bool) {
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return "", false
	}
	return addr.Unmap().String(), true
}

// ErrIPHistoryNotFound is returned when an IP has no stored day in the period.
var ErrIPHistoryNotFound = errors.New("no traffic recorded for this IP in the period")

// IPDayHistory is one stored day of one IP.
type IPDayHistory struct {
	Day                          time.Time
	Requests, Count4xx, Count5xx int
	Classification               Classification
}

// KeyCount is a value and how many requests used it in a period.
type KeyCount struct {
	Value    string
	Requests int
}

// IPHistory is what the daily summary knows about one IP in a period.
type IPHistory struct {
	IP            string
	Location      IPLocation     // from the most recent day
	Days          []IPDayHistory // oldest first, only days with a row
	TopPaths      []KeyCount
	TopUserAgents []KeyCount
}

// IPHistoryReader reads the daily summary of one IP.
type IPHistoryReader interface {
	// IPHistory returns the days of ip between from and to (UTC days, inclusive) and its topN paths and user agents.
	IPHistory(ip string, from, to time.Time, topN int) (IPHistory, error)
}
