package domain

import "time"

const (
	DailyDigestTopN          = 5  // countries and malicious IPs listed
	DailyDigestMaxBlockedIPs = 10 // blocked IPs listed; the total is always shown
)

// DayLayout is the "YYYY-MM-DD" format of a UTC day.
const DayLayout = "2006-01-02"

// dailyDigestTimeLayout is the "HH:MM" format of the digest schedule.
const dailyDigestTimeLayout = "15:04"

// DailyDigestSchedule is the UTC time of day after which yesterday's digest is sent.
type DailyDigestSchedule struct {
	at time.Duration // since 00:00 UTC
}

// ParseDailyDigestSchedule accepts "HH:MM" (00:00–23:59).
func ParseDailyDigestSchedule(s string) (DailyDigestSchedule, bool) {
	if len(s) != len(dailyDigestTimeLayout) {
		return DailyDigestSchedule{}, false
	}
	t, err := time.Parse(dailyDigestTimeLayout, s)
	if err != nil {
		return DailyDigestSchedule{}, false
	}
	return DailyDigestSchedule{at: time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute}, true
}

// DueDay returns the day to send at now: yesterday (UTC), if now is at or after
// today's send time and yesterday is after lastSent. sent=false means nothing was ever sent.
func (s DailyDigestSchedule) DueDay(now, lastSent time.Time, sent bool) (time.Time, bool) {
	today := DayOf(now)
	yesterday := today.AddDate(0, 0, -1)
	if now.Before(today.Add(s.at)) {
		return time.Time{}, false
	}
	if sent && !yesterday.After(DayOf(lastSent)) {
		return time.Time{}, false
	}
	return yesterday, true
}

// DailyDigest is the summary of one UTC day.
type DailyDigest struct {
	Day          time.Time
	IPs          int
	Requests     int
	IPsByVerdict map[Verdict]int   // aggregated verdict of the day, as in the access list
	TopCountries []CountryAccess   // malicious IPs only, as in the access map
	TopIPs       []IPAccessSummary // malicious, most requests first
	BlockedIPs   []string          // first blocked first, at most the limit asked
	BlockedTotal int               // distinct IPs blocked that day
}

// DailyDigestReader reads the summary of one day.
type DailyDigestReader interface {
	DailyDigest(day time.Time, topN, maxBlocked int) (DailyDigest, error)
}

// DailyDigestLog remembers which days were already sent.
type DailyDigestLog interface {
	LastDigestDay() (day time.Time, sent bool, err error)
	MarkDigestSent(day, at time.Time) error
}
