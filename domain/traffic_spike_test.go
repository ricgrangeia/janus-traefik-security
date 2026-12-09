package domain

import (
	"testing"
	"time"
)

func TestSpikeRuleIsSpike(t *testing.T) {
	rule := SpikeRule{Factor: 5, MinRequests: 200}
	cases := []struct {
		requests int
		baseline float64
		want     bool
	}{
		{250, 10, true},
		{250, 60, false},
		{199, 0, false},
		{200, 0, true},
		{1000, 200, false},
		{1001, 200, true},
	}
	for _, c := range cases {
		if got := rule.IsSpike(c.requests, c.baseline); got != c.want {
			t.Errorf("IsSpike(%d, %v) = %v, want %v", c.requests, c.baseline, got, c.want)
		}
	}
}

func TestHourlyComparisonBaselineAverage(t *testing.T) {
	if got := (HourlyComparison{BaselineTotal: 70}).BaselineAverage(); got != 10 {
		t.Errorf("BaselineAverage(70) = %v, want 10", got)
	}
	if got := (HourlyComparison{}).BaselineAverage(); got != 0 {
		t.Errorf("BaselineAverage(0) = %v, want 0", got)
	}
}

func TestHourlyTrafficOf(t *testing.T) {
	h10 := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	h11 := h10.Add(time.Hour)
	byHour := map[time.Time]int{h10: 3, h11: 1}

	t.Run("known country and ASN give two rows per hour", func(t *testing.T) {
		loc := IPLocation{CountryCode: "RU", CountryName: "Russia", ASN: 12389, ASNOrg: "Rostelecom"}
		rows := HourlyTrafficOf(loc, byHour)
		if len(rows) != 4 {
			t.Fatalf("rows = %v, want 4", rows)
		}
		want := map[HourlyTraffic]bool{
			{Hour: h10, Dimension: TrafficDimensionCountry, Key: "RU", Label: "Russia", Requests: 3}:    true,
			{Hour: h11, Dimension: TrafficDimensionCountry, Key: "RU", Label: "Russia", Requests: 1}:    true,
			{Hour: h10, Dimension: TrafficDimensionASN, Key: "12389", Label: "Rostelecom", Requests: 3}: true,
			{Hour: h11, Dimension: TrafficDimensionASN, Key: "12389", Label: "Rostelecom", Requests: 1}: true,
		}
		for _, r := range rows {
			if !want[r] {
				t.Errorf("unexpected row %+v", r)
			}
		}
	})

	t.Run("unknown origins are skipped", func(t *testing.T) {
		for _, loc := range []IPLocation{
			{CountryCode: UnknownCountryCode},
			{CountryCode: ""},
		} {
			if rows := HourlyTrafficOf(loc, byHour); len(rows) != 0 {
				t.Errorf("HourlyTrafficOf(%+v) = %v, want none", loc, rows)
			}
		}
	})
}

func TestParseTrafficDimension(t *testing.T) {
	for _, s := range []string{"COUNTRY", "ASN"} {
		if d, ok := ParseTrafficDimension(s); !ok || string(d) != s {
			t.Errorf("ParseTrafficDimension(%q) = %q, %v", s, d, ok)
		}
	}
	if _, ok := ParseTrafficDimension("city"); ok {
		t.Error(`ParseTrafficDimension("city") accepted`)
	}
}

func TestSpikeAlertActiveAt(t *testing.T) {
	at := time.Date(2026, 12, 8, 10, 5, 0, 0, time.UTC)
	a := SpikeAlert{At: at}
	if !a.ActiveAt(at.Add(59 * time.Minute)) {
		t.Error("not active after 59 min")
	}
	if a.ActiveAt(at.Add(60 * time.Minute)) {
		t.Error("still active after 60 min")
	}
}
