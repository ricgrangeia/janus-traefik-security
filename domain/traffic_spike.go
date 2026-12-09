package domain

import (
	"strconv"
	"time"
)

const (
	SpikeBaselineDays       = 7              // days averaged for the same hour
	SpikeRetentionDays      = 8              // hourly rows and alerts kept; > SpikeBaselineDays
	SpikeAlertCooldown      = time.Hour      // same (dimension, key) is not alerted again before this
	SpikeAlertRecentWindow  = 24 * time.Hour // alerts listed on the dashboard
	SpikeAlertListMax       = 20
	DefaultSpikeFactor      = 5.0
	DefaultSpikeMinRequests = 200
)

// TrafficDimension is what a traffic spike is grouped by.
type TrafficDimension string

const (
	TrafficDimensionCountry TrafficDimension = "COUNTRY"
	TrafficDimensionASN     TrafficDimension = "ASN"
)

// ParseTrafficDimension accepts the stored name of a dimension.
func ParseTrafficDimension(s string) (TrafficDimension, bool) {
	switch d := TrafficDimension(s); d {
	case TrafficDimensionCountry, TrafficDimensionASN:
		return d, true
	default:
		return "", false
	}
}

// HourlyTraffic is the requests of one country or operator in one UTC hour.
type HourlyTraffic struct {
	Hour      time.Time
	Dimension TrafficDimension
	Key       string // country code or ASN number
	Label     string // country name or ASN organisation
	Requests  int
}

// HourlyTrafficOf splits one IP's requests per hour into country and operator rows; unknown origins are skipped.
func HourlyTrafficOf(loc IPLocation, byHour map[time.Time]int) []HourlyTraffic {
	knownCountry := loc.CountryCode != "" && loc.CountryCode != UnknownCountryCode
	knownASN := loc.ASN != 0
	var rows []HourlyTraffic
	for hour, n := range byHour {
		if knownCountry {
			rows = append(rows, HourlyTraffic{Hour: hour, Dimension: TrafficDimensionCountry, Key: loc.CountryCode, Label: loc.CountryName, Requests: n})
		}
		if knownASN {
			key := strconv.FormatUint(uint64(loc.ASN), 10)
			rows = append(rows, HourlyTraffic{Hour: hour, Dimension: TrafficDimensionASN, Key: key, Label: loc.ASNOrg, Requests: n})
		}
	}
	return rows
}

// HourlyComparison is one country or operator in the current hour against the same hour of the previous days.
type HourlyComparison struct {
	Dimension     TrafficDimension
	Key, Label    string
	Requests      int // this hour so far
	BaselineTotal int // same hour, SpikeBaselineDays previous days
}

// BaselineAverage is BaselineTotal / SpikeBaselineDays; missing days count 0.
func (c HourlyComparison) BaselineAverage() float64 {
	return float64(c.BaselineTotal) / SpikeBaselineDays
}

// SpikeRule decides when an hour is a spike.
type SpikeRule struct {
	Factor      float64
	MinRequests int
}

// IsSpike: requests >= MinRequests and requests > Factor × baseline. With no history (baseline 0) only the minimum applies.
func (r SpikeRule) IsSpike(requests int, baseline float64) bool {
	return requests >= r.MinRequests && float64(requests) > r.Factor*baseline
}

// SpikeAlert is one stored spike alert.
type SpikeAlert struct {
	Dimension  TrafficDimension
	Key, Label string
	Hour       time.Time
	Requests   int
	Baseline   float64
	At         time.Time
}

// ActiveAt reports whether the alert is still inside its cooldown at now.
func (a SpikeAlert) ActiveAt(now time.Time) bool {
	return now.Sub(a.At) < SpikeAlertCooldown
}

// SpikeAlertStatus is an alert as listed on the dashboard.
type SpikeAlertStatus struct {
	SpikeAlert
	Active bool
}

// HourlyTrafficRepository stores the hourly rows (written by the access summary recorder).
type HourlyTrafficRepository interface {
	AddHourlyTraffic(rows []HourlyTraffic) error // sums requests into existing rows
	PurgeHourlyTrafficBefore(hour time.Time) (int64, error)
}

// HourlyTrafficReader compares the current hour with the same hour of previous days.
type HourlyTrafficReader interface {
	HourlyComparison(hour time.Time, baselineDays int) ([]HourlyComparison, error) // only keys with traffic in hour
}

// SpikeAlertRepository stores alerts for deduplication and the dashboard.
type SpikeAlertRepository interface {
	AddSpikeAlert(a SpikeAlert) error
	SpikeAlertsSince(since time.Time) ([]SpikeAlert, error) // newest first
	PurgeSpikeAlertsBefore(t time.Time) (int64, error)
}
