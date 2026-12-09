package domain

import (
	"testing"
	"time"
)

func TestParseDailyDigestSchedule(t *testing.T) {
	cases := map[string]bool{
		"06:30": true, "00:00": true, "23:59": true,
		"9:00": false, " 09:00": false, "24:00": false, "09:60": false, "": false, "abc": false,
	}
	for in, want := range cases {
		if _, ok := ParseDailyDigestSchedule(in); ok != want {
			t.Errorf("ParseDailyDigestSchedule(%q) ok = %v, want %v", in, ok, want)
		}
	}
}

func TestDailyDigestDueDay(t *testing.T) {
	s, ok := ParseDailyDigestSchedule("06:30")
	if !ok {
		t.Fatal("parse 06:30")
	}
	day := func(d int) time.Time { return time.Date(2026, 12, d, 0, 0, 0, 0, time.UTC) }
	at := func(d, h, m int) time.Time { return time.Date(2026, 12, d, h, m, 0, 0, time.UTC) }
	plus2 := time.FixedZone("UTC+2", 2*60*60)

	cases := []struct {
		name     string
		now      time.Time
		lastSent time.Time
		sent     bool
		wantDue  bool
		wantDay  time.Time
	}{
		{"before the time, nothing sent", at(8, 6, 29), time.Time{}, false, false, time.Time{}},
		{"at the time, nothing sent", at(8, 6, 30), time.Time{}, false, true, day(7)},
		{"yesterday already sent", at(8, 23, 0), day(7), true, false, time.Time{}},
		{"day before yesterday sent", at(8, 23, 0), day(6), true, true, day(7)},
		{"next day before the time", at(9, 0, 10), day(7), true, false, time.Time{}},
		{"other time zone counts in UTC", time.Date(2026, 12, 8, 7, 30, 0, 0, plus2), time.Time{}, false, false, time.Time{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, due := s.DueDay(c.now, c.lastSent, c.sent)
			if due != c.wantDue || !got.Equal(c.wantDay) {
				t.Errorf("DueDay = (%v, %v), want (%v, %v)", got, due, c.wantDay, c.wantDue)
			}
		})
	}
}
