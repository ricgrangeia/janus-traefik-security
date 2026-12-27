package domain

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

// ErrInvalidAccessQuery is returned when an access list query has a value outside the allowed ones.
var ErrInvalidAccessQuery = errors.New("invalid access query")

// AccessPeriod is how many days, ending today (UTC), the access list covers.
type AccessPeriod int

const (
	AccessPeriodToday   AccessPeriod = 1
	AccessPeriodWeek    AccessPeriod = 7
	AccessPeriodMonth   AccessPeriod = 30
	AccessPeriodQuarter AccessPeriod = 90
)

// ParseAccessPeriod accepts only the number of days of a known period.
func ParseAccessPeriod(s string) (AccessPeriod, bool) {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, false
	}
	switch p := AccessPeriod(n); p {
	case AccessPeriodToday, AccessPeriodWeek, AccessPeriodMonth, AccessPeriodQuarter:
		return p, true
	}
	return 0, false
}

// FirstDay returns the first UTC day of the period that ends on the day of now.
func (p AccessPeriod) FirstDay(now time.Time) time.Time {
	return DayOf(now).AddDate(0, 0, -(int(p) - 1))
}

// AccessSortField is a column the access list can be sorted by.
type AccessSortField string

const (
	AccessSortIP        AccessSortField = "ip"
	AccessSortOperator  AccessSortField = "operator"
	AccessSortCountry   AccessSortField = "country"
	AccessSortCity      AccessSortField = "city"
	AccessSortRequests  AccessSortField = "requests"
	AccessSortErrorRate AccessSortField = "error_rate"
	AccessSortTopRouter AccessSortField = "top_router"
	AccessSortVerdict   AccessSortField = "verdict" // by severity, not alphabetically
	AccessSortLastSeen  AccessSortField = "last_seen"
)

// ParseAccessSortField accepts only the exact name of a sort field.
func ParseAccessSortField(s string) (AccessSortField, bool) {
	switch f := AccessSortField(s); f {
	case AccessSortIP, AccessSortOperator, AccessSortCountry, AccessSortCity, AccessSortRequests,
		AccessSortErrorRate, AccessSortTopRouter, AccessSortVerdict, AccessSortLastSeen:
		return f, true
	}
	return "", false
}

// SortOrder is the direction of a sort.
type SortOrder string

const (
	SortAsc  SortOrder = "asc"
	SortDesc SortOrder = "desc"
)

// ParseSortOrder accepts only "asc" or "desc".
func ParseSortOrder(s string) (SortOrder, bool) {
	switch o := SortOrder(s); o {
	case SortAsc, SortDesc:
		return o, true
	}
	return "", false
}

const countryCodeLen = 2

// ParseCountryCode accepts a two-letter ISO code (any case) and returns it upper-cased.
func ParseCountryCode(s string) (string, bool) {
	if len(s) != countryCodeLen {
		return "", false
	}
	code := strings.ToUpper(s)
	for _, c := range code {
		if c < 'A' || c > 'Z' {
			return "", false
		}
	}
	return code, true
}

const (
	DefaultAccessPageSize = 50
	MaxAccessPageSize     = 200
)

// AccessQuery selects, filters, sorts and pages the per-IP access list. From and To are UTC days, inclusive.
type AccessQuery struct {
	From, To time.Time
	Country  string      // "" = all
	Verdict  Verdict     // "" = all
	AIBot    AIBotFilter // "" = all
	Sort     AccessSortField
	Order    SortOrder
	Page     int // 1-based
	PageSize int
}

// IPAccessSummary is one IP aggregated over a period.
type IPAccessSummary struct {
	IP             string
	Location       IPLocation // from the most recent day of the period
	Requests       int
	Count4xx       int
	Count5xx       int
	TopRouter      string
	LastSeen       time.Time
	Classification Classification // most severe of the period
}

// ErrorRate is (4xx+5xx)/requests, or 0 without requests.
func (s IPAccessSummary) ErrorRate() float64 {
	if s.Requests == 0 {
		return 0
	}
	return float64(s.Count4xx+s.Count5xx) / float64(s.Requests)
}

// CountryAccess is how many IPs and requests came from one country in a period.
type CountryAccess struct {
	CountryCode, CountryName string
	IPs, Requests            int
}

// IPAccessReader reads the daily access summary aggregated per IP.
type IPAccessReader interface {
	// ListAccess returns one page of IPs and the total number of IPs matching q.
	ListAccess(q AccessQuery) ([]IPAccessSummary, int, error)
	// AccessCountries returns the countries seen between from and to, most IPs first.
	AccessCountries(from, to time.Time) ([]CountryAccess, error)
}
