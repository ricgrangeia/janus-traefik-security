package domain

import (
	"testing"
	"time"
)

func TestParseAccessPeriod(t *testing.T) {
	cases := []struct {
		in   string
		want AccessPeriod
		ok   bool
	}{
		{"1", AccessPeriodToday, true},
		{"7", AccessPeriodWeek, true},
		{"30", AccessPeriodMonth, true},
		{"90", AccessPeriodQuarter, true},
		{"0", 0, false},
		{"2", 0, false},
		{"365", 0, false},
		{"", 0, false},
		{"abc", 0, false},
		{"-7", 0, false},
	}
	for _, c := range cases {
		got, ok := ParseAccessPeriod(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("ParseAccessPeriod(%q) = %v, %v; want %v, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestAccessPeriodFirstDay(t *testing.T) {
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		p    AccessPeriod
		want time.Time
	}{
		{AccessPeriodToday, time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)},
		{AccessPeriodWeek, time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)},
		{AccessPeriodQuarter, time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)},
	}
	for _, c := range cases {
		if got := c.p.FirstDay(now); !got.Equal(c.want) {
			t.Errorf("AccessPeriod(%d).FirstDay = %v, want %v", c.p, got, c.want)
		}
	}
}

func TestParseAccessSortField(t *testing.T) {
	valid := []AccessSortField{AccessSortIP, AccessSortOperator, AccessSortCountry, AccessSortCity,
		AccessSortRequests, AccessSortErrorRate, AccessSortTopRouter, AccessSortVerdict, AccessSortLastSeen}
	for _, f := range valid {
		if got, ok := ParseAccessSortField(string(f)); !ok || got != f {
			t.Errorf("ParseAccessSortField(%q) = %q, %v; want accepted", f, got, ok)
		}
	}
	for _, in := range []string{"requests;DROP", "", "REQUESTS"} {
		if got, ok := ParseAccessSortField(in); ok {
			t.Errorf("ParseAccessSortField(%q) = %q, accepted; want rejected", in, got)
		}
	}
}

func TestParseSortOrder(t *testing.T) {
	for _, o := range []SortOrder{SortAsc, SortDesc} {
		if got, ok := ParseSortOrder(string(o)); !ok || got != o {
			t.Errorf("ParseSortOrder(%q) = %q, %v; want accepted", o, got, ok)
		}
	}
	for _, in := range []string{"requests;DROP", "", "DESC"} {
		if got, ok := ParseSortOrder(in); ok {
			t.Errorf("ParseSortOrder(%q) = %q, accepted; want rejected", in, got)
		}
	}
}

func TestParseCountryCode(t *testing.T) {
	if got, ok := ParseCountryCode("pt"); !ok || got != "PT" {
		t.Errorf("ParseCountryCode(pt) = %q, %v; want PT, true", got, ok)
	}
	for _, in := range []string{"PRT", "P1", "", "p t"} {
		if got, ok := ParseCountryCode(in); ok {
			t.Errorf("ParseCountryCode(%q) = %q, accepted; want rejected", in, got)
		}
	}
}

func TestIPAccessSummaryErrorRate(t *testing.T) {
	if got := (IPAccessSummary{}).ErrorRate(); got != 0 {
		t.Errorf("ErrorRate without requests = %v, want 0", got)
	}
	s := IPAccessSummary{Requests: 10, Count4xx: 2, Count5xx: 1}
	if got := s.ErrorRate(); got != 0.3 {
		t.Errorf("ErrorRate = %v, want 0.3", got)
	}
}
