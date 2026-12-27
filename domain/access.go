package domain

import "time"

// StatusClass groups HTTP status codes into the buckets Janus counts.
type StatusClass int

const (
	StatusOther StatusClass = iota
	Status2xx
	Status4xx
	Status5xx
)

// ClassifyStatus maps an HTTP status code to its StatusClass.
func ClassifyStatus(code int) StatusClass {
	switch {
	case code >= 200 && code < 300:
		return Status2xx
	case code >= 400 && code < 500:
		return Status4xx
	case code >= 500:
		return Status5xx
	default:
		return StatusOther
	}
}

// DayOf returns midnight UTC of the day t falls on.
func DayOf(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

// HourOf returns the start of the UTC hour t falls on.
func HourOf(t time.Time) time.Time {
	return t.UTC().Truncate(time.Hour)
}

// UnknownCountryCode is the country code GeoIP gives when it does not know the IP.
const UnknownCountryCode = "--"

// IPDayTraffic holds the request totals of one IP on one UTC day.
type IPDayTraffic struct {
	Day      time.Time
	IP       string
	Requests int
	Count2xx int
	Count4xx int
	Count5xx int
	Routers  map[string]int
	// Paths and UserAgents are capped at AccessDetailKind.MaxPerDay distinct keys.
	Paths      map[string]int
	UserAgents map[string]int
	LastSeen   time.Time
	// ScanProbe is true when at least one request of this batch asked for a scan path.
	ScanProbe bool
	// AIBots counts the requests whose user agent claims to be an AI bot.
	AIBots map[AIBotHit]int
	// RequestsByHour counts requests per UTC hour start.
	RequestsByHour map[time.Time]int
}

// Add counts one request into the totals.
func (t *IPDayTraffic) Add(status int, router, path, ua string, ts time.Time) {
	t.Requests++
	if t.RequestsByHour == nil {
		t.RequestsByHour = make(map[time.Time]int)
	}
	t.RequestsByHour[HourOf(ts)]++
	if IsScanPath(path) {
		t.ScanProbe = true
	}
	switch ClassifyStatus(status) {
	case Status2xx:
		t.Count2xx++
	case Status4xx:
		t.Count4xx++
	case Status5xx:
		t.Count5xx++
	}
	if router != "" {
		if t.Routers == nil {
			t.Routers = make(map[string]int)
		}
		t.Routers[router]++
	}
	if p := NormalizePath(path); p != "" {
		t.Paths = addCapped(t.Paths, p, AccessDetailPath.MaxPerDay())
	}
	if u := TruncateUserAgent(ua); u != "" {
		t.UserAgents = addCapped(t.UserAgents, u, AccessDetailUserAgent.MaxPerDay())
	}
	if ts.After(t.LastSeen) {
		t.LastSeen = ts
	}
}

// AddAIBot counts one request, already passed to Add, whose user agent claims to be bot.
func (t *IPDayTraffic) AddAIBot(bot, router string) {
	if t.AIBots == nil {
		t.AIBots = make(map[AIBotHit]int)
	}
	t.AIBots[AIBotHit{Bot: bot, Router: router}]++
}

// addCapped counts key in m, creating m if needed; a new key is only added while m has fewer than limit keys.
func addCapped(m map[string]int, key string, limit int) map[string]int {
	if m == nil {
		m = make(map[string]int)
	}
	if _, exists := m[key]; exists || len(m) < limit {
		m[key]++
	}
	return m
}

// IPLocation is the geographic and network origin of an IP.
type IPLocation struct {
	CountryCode string
	CountryName string
	City        string
	Latitude    float64
	Longitude   float64
	ASN         uint
	ASNOrg      string
}

// IPDailyAccess is the stored daily summary of one IP.
type IPDailyAccess struct {
	IPDayTraffic
	Location       IPLocation
	Classification Classification
	// TopRouter is only filled when reading from the repository.
	TopRouter string
}

// IPDailyAccessRepository persists daily per-IP access summaries.
type IPDailyAccessRepository interface {
	// UpsertDaily adds the totals of each record to the stored (day, IP) row.
	UpsertDaily(records []IPDailyAccess) error
	// PurgeBefore deletes all access history (daily rows, details, Shield events) older than day
	// and returns the daily rows removed.
	PurgeBefore(day time.Time) (int64, error)
	// DailyAccess returns all rows of day, busiest IP first.
	DailyAccess(day time.Time) ([]IPDailyAccess, error)
	// UpdateClassifications sets the classification of existing (day, IP) rows; missing rows are ignored.
	UpdateClassifications(day time.Time, changes map[string]Classification) error
}
