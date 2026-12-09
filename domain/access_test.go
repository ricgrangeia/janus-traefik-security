package domain

import (
	"fmt"
	"testing"
	"time"
)

func TestClassifyStatus(t *testing.T) {
	cases := []struct {
		code int
		want StatusClass
	}{
		{199, StatusOther},
		{200, Status2xx},
		{299, Status2xx},
		{304, StatusOther},
		{404, Status4xx},
		{499, Status4xx},
		{500, Status5xx},
		{503, Status5xx},
		{0, StatusOther},
	}
	for _, c := range cases {
		if got := ClassifyStatus(c.code); got != c.want {
			t.Errorf("ClassifyStatus(%d) = %v, want %v", c.code, got, c.want)
		}
	}
}

func TestDayOf(t *testing.T) {
	plusOne := time.FixedZone("+01:00", 3600)
	cases := []struct {
		name string
		in   time.Time
		want time.Time
	}{
		{"end of day", time.Date(2026, 12, 8, 23, 59, 59, 0, time.UTC), time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)},
		{"start of day", time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)},
		{"offset zone falls on previous UTC day", time.Date(2026, 12, 9, 0, 30, 0, 0, plusOne), time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := DayOf(c.in)
			if !got.Equal(c.want) || got.Location() != time.UTC {
				t.Errorf("DayOf(%v) = %v, want %v", c.in, got, c.want)
			}
		})
	}
}

func TestHourOf(t *testing.T) {
	plusOne := time.FixedZone("+01:00", 3600)
	cases := []struct {
		name string
		in   time.Time
		want time.Time
	}{
		{"end of hour", time.Date(2026, 12, 8, 10, 59, 59, 0, time.UTC), time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)},
		{"offset zone", time.Date(2026, 12, 8, 11, 30, 0, 0, plusOne), time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := HourOf(c.in)
			if !got.Equal(c.want) || got.Location() != time.UTC {
				t.Errorf("HourOf(%v) = %v, want %v", c.in, got, c.want)
			}
		})
	}
}

func TestIPDayTrafficAddRequestsByHour(t *testing.T) {
	before := time.Date(2026, 12, 8, 23, 59, 59, 0, time.UTC)
	after := time.Date(2026, 12, 9, 0, 0, 1, 0, time.UTC)
	var tr IPDayTraffic
	tr.Add(200, "web", "/", "", before)
	tr.Add(200, "web", "/", "", after)
	want := map[time.Time]int{
		time.Date(2026, 12, 8, 23, 0, 0, 0, time.UTC): 1,
		time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC):  1,
	}
	if len(tr.RequestsByHour) != len(want) {
		t.Fatalf("RequestsByHour = %v, want %v", tr.RequestsByHour, want)
	}
	for h, n := range want {
		if tr.RequestsByHour[h] != n {
			t.Errorf("RequestsByHour[%v] = %d, want %d", h, tr.RequestsByHour[h], n)
		}
	}
}

func TestIPDayTrafficAdd(t *testing.T) {
	t1 := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Minute)
	var tr IPDayTraffic
	tr.Add(200, "web", "/", "", t2)
	tr.Add(404, "web", "/missing", "", t1)
	tr.Add(503, "api", "/api", "", t1)
	tr.Add(301, "", "/old", "", t1)
	if tr.ScanProbe {
		t.Error("ScanProbe = true without a scan path")
	}
	tr.Add(404, "web", "/.env", "", t1)

	if !tr.ScanProbe {
		t.Error("ScanProbe = false after /.env")
	}
	if tr.Requests != 5 || tr.Count2xx != 1 || tr.Count4xx != 2 || tr.Count5xx != 1 {
		t.Errorf("counts = %d/%d/%d/%d, want 5/1/2/1", tr.Requests, tr.Count2xx, tr.Count4xx, tr.Count5xx)
	}
	if len(tr.Routers) != 2 || tr.Routers["web"] != 3 || tr.Routers["api"] != 1 {
		t.Errorf("routers = %v, want web:3 api:1", tr.Routers)
	}
	if !tr.LastSeen.Equal(t2) {
		t.Errorf("LastSeen = %v, want %v", tr.LastSeen, t2)
	}
}

func TestIPDayTrafficAddDetails(t *testing.T) {
	ts := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

	t.Run("query string is dropped", func(t *testing.T) {
		var tr IPDayTraffic
		tr.Add(200, "web", "/a?x=1", "curl/8.0", ts)
		tr.Add(200, "web", "/a?y=2", "curl/8.0", ts)
		if len(tr.Paths) != 1 || tr.Paths["/a"] != 2 {
			t.Errorf("Paths = %v, want /a:2", tr.Paths)
		}
		if len(tr.UserAgents) != 1 || tr.UserAgents["curl/8.0"] != 2 {
			t.Errorf("UserAgents = %v, want curl/8.0:2", tr.UserAgents)
		}
	})

	t.Run("paths are capped, existing keys still add up", func(t *testing.T) {
		var tr IPDayTraffic
		for i := 0; i < 40; i++ {
			tr.Add(404, "web", fmt.Sprintf("/p%d", i), "", ts)
		}
		tr.Add(404, "web", "/p0", "", ts)
		if len(tr.Paths) != MaxDailyPathsPerIP {
			t.Errorf("len(Paths) = %d, want %d", len(tr.Paths), MaxDailyPathsPerIP)
		}
		if tr.Paths["/p0"] != 2 {
			t.Errorf("Paths[/p0] = %d, want 2", tr.Paths["/p0"])
		}
		if _, ok := tr.Paths["/p39"]; ok {
			t.Error("/p39 kept past the cap")
		}
	})

	t.Run("user agents are capped", func(t *testing.T) {
		var tr IPDayTraffic
		for i := 0; i < 10; i++ {
			tr.Add(200, "web", "/", fmt.Sprintf("ua-%d", i), ts)
		}
		if len(tr.UserAgents) != MaxDailyUserAgentsPerIP {
			t.Errorf("len(UserAgents) = %d, want %d", len(tr.UserAgents), MaxDailyUserAgentsPerIP)
		}
	})

	t.Run("empty path and user agent are not counted", func(t *testing.T) {
		var tr IPDayTraffic
		tr.Add(200, "web", "", "", ts)
		tr.Add(200, "web", "?only=query", "", ts)
		if len(tr.Paths) != 0 || len(tr.UserAgents) != 0 {
			t.Errorf("Paths = %v, UserAgents = %v, want both empty", tr.Paths, tr.UserAgents)
		}
		if tr.Requests != 2 {
			t.Errorf("Requests = %d, want 2", tr.Requests)
		}
	})
}
