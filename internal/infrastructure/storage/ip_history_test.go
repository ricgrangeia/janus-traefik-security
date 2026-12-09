package storage

import (
	"errors"
	"fmt"
	"testing"

	"github.com/janus-project/janus/domain"
)

func withDetails(rec domain.IPDailyAccess, paths, uas map[string]int) domain.IPDailyAccess {
	rec.Paths, rec.UserAgents = paths, uas
	return rec
}

func kc(value string, requests int) domain.KeyCount {
	return domain.KeyCount{Value: value, Requests: requests}
}

func mustHistory(t *testing.T, r *SQLiteRepository, ip string, fromDaysBefore int) domain.IPHistory {
	t.Helper()
	h, err := r.IPHistory(ip, daysBefore(fromDaysBefore), testDay, domain.IPHistoryTopKeys)
	if err != nil {
		t.Fatalf("IPHistory(%s): %v", ip, err)
	}
	return h
}

func countDetails(t *testing.T, r *SQLiteRepository, ip string, kind domain.AccessDetailKind, dayBefore int) int {
	t.Helper()
	var n int
	if err := r.db.QueryRow(`SELECT COUNT(*) FROM ip_daily_details WHERE day = ? AND ip = ? AND kind = ?`,
		daysBefore(dayBefore).Format(dayLayout), ip, string(kind)).Scan(&n); err != nil {
		t.Fatalf("count details: %v", err)
	}
	return n
}

func TestIPHistoryDaysAndPeriod(t *testing.T) {
	r, _ := newTestRepo(t)
	beijing := domain.IPLocation{CountryCode: "CN", CountryName: "China", City: "Beijing", ASN: 4134, ASNOrg: "Chinanet"}
	shanghai := beijing
	shanghai.City = "Shanghai"
	mustUpsert(t, r,
		classified(record(daysBefore(40), "A", 20, 20, 0, 0, nil, daysBefore(40), beijing), domain.VerdictUnknown, domain.VerdictSourceRules),
		classified(record(daysBefore(3), "A", 50, 10, 40, 0, nil, daysBefore(3), beijing), domain.VerdictSuspicious, domain.VerdictSourceRules),
		classified(record(testDay, "A", 120, 0, 100, 20, nil, testDay, shanghai), domain.VerdictHostile, domain.VerdictSourceAI),
		classified(record(testDay, "B", 7, 7, 0, 0, nil, testDay, domain.IPLocation{City: "Lisbon"}), domain.VerdictUnknown, domain.VerdictSourceRules),
	)

	h := mustHistory(t, r, "A", 89)
	want := []domain.IPDayHistory{
		{Day: daysBefore(40), Requests: 20, Classification: domain.Classification{Verdict: domain.VerdictUnknown, Source: domain.VerdictSourceRules}},
		{Day: daysBefore(3), Requests: 50, Count4xx: 40, Classification: domain.Classification{Verdict: domain.VerdictSuspicious, Source: domain.VerdictSourceRules}},
		{Day: testDay, Requests: 120, Count4xx: 100, Count5xx: 20, Classification: domain.Classification{Verdict: domain.VerdictHostile, Source: domain.VerdictSourceAI}},
	}
	if len(h.Days) != len(want) {
		t.Fatalf("got %d days, want %d: %+v", len(h.Days), len(want), h.Days)
	}
	for i, w := range want {
		if g := h.Days[i]; !g.Day.Equal(w.Day) || g.Requests != w.Requests || g.Count4xx != w.Count4xx ||
			g.Count5xx != w.Count5xx || g.Classification != w.Classification {
			t.Errorf("day %d = %+v, want %+v", i, g, w)
		}
	}
	if h.IP != "A" || h.Location != shanghai {
		t.Errorf("IP/Location = %s/%+v, want A/%+v", h.IP, h.Location, shanghai)
	}

	if h := mustHistory(t, r, "A", 10); len(h.Days) != 2 {
		t.Errorf("from D-10: got %d days, want 2", len(h.Days))
	}
	if h := mustHistory(t, r, "B", 89); len(h.Days) != 1 || h.Days[0].Requests != 7 {
		t.Errorf("B mixed with A: %+v", h.Days)
	}
}

func TestIPHistoryTopDetailsSumAcrossCycles(t *testing.T) {
	r, _ := newTestRepo(t)
	loc := domain.IPLocation{}
	mustUpsert(t, r, withDetails(record(daysBefore(3), "A", 1, 1, 0, 0, nil, daysBefore(3), loc),
		map[string]int{"/a": 10, "/b": 3, "/c": 1}, map[string]int{"curl": 5}))
	mustUpsert(t, r, withDetails(record(testDay, "A", 1, 1, 0, 0, nil, testDay, loc),
		map[string]int{"/a": 5, "/d": 4, "/e": 4, "/f": 2}, map[string]int{"curl": 1, "Mozilla": 2}))
	// A second cycle on the same day adds up.
	mustUpsert(t, r, withDetails(record(testDay, "A", 1, 1, 0, 0, nil, testDay, loc),
		map[string]int{"/f": 1}, nil))

	h := mustHistory(t, r, "A", 89)
	wantPaths := []domain.KeyCount{kc("/a", 15), kc("/d", 4), kc("/e", 4), kc("/b", 3), kc("/f", 3)}
	if fmt.Sprint(h.TopPaths) != fmt.Sprint(wantPaths) {
		t.Errorf("TopPaths = %v, want %v", h.TopPaths, wantPaths)
	}
	wantUAs := []domain.KeyCount{kc("curl", 6), kc("Mozilla", 2)}
	if fmt.Sprint(h.TopUserAgents) != fmt.Sprint(wantUAs) {
		t.Errorf("TopUserAgents = %v, want %v", h.TopUserAgents, wantUAs)
	}
}

func TestUpsertDailyCapsDetailsAcrossCycles(t *testing.T) {
	r, _ := newTestRepo(t)
	loc := domain.IPLocation{}
	fill := func(prefix string, n int) map[string]int {
		m := make(map[string]int, n)
		for i := 0; i < n; i++ {
			m[fmt.Sprintf("%s%d", prefix, i)] = 1
		}
		return m
	}
	mustUpsert(t, r, withDetails(record(testDay, "A", 1, 1, 0, 0, nil, testDay, loc),
		fill("/p", domain.MaxDailyPathsPerIP), fill("ua", domain.MaxDailyUserAgentsPerIP)))
	mustUpsert(t, r, withDetails(record(testDay, "A", 1, 1, 0, 0, nil, testDay, loc),
		map[string]int{"/new": 1, "/p0": 5}, map[string]int{"ua-new": 1, "ua0": 5}))

	for _, c := range []struct {
		kind     domain.AccessDetailKind
		existing string
		fresh    string
	}{
		{domain.AccessDetailPath, "/p0", "/new"},
		{domain.AccessDetailUserAgent, "ua0", "ua-new"},
	} {
		if n := countDetails(t, r, "A", c.kind, 0); n != c.kind.MaxPerDay() {
			t.Errorf("%s: %d values stored, want %d", c.kind, n, c.kind.MaxPerDay())
		}
		var requests int
		if err := r.db.QueryRow(`SELECT requests FROM ip_daily_details WHERE day = ? AND ip = 'A' AND kind = ? AND value = ?`,
			testDay.Format(dayLayout), string(c.kind), c.existing).Scan(&requests); err != nil || requests != 6 {
			t.Errorf("%s %s: requests = %d, %v; want 6", c.kind, c.existing, requests, err)
		}
	}

	mustUpsert(t, r, withDetails(record(daysBefore(1), "A", 1, 1, 0, 0, nil, daysBefore(1), loc),
		map[string]int{"/new": 1}, nil))
	if n := countDetails(t, r, "A", domain.AccessDetailPath, 1); n != 1 {
		t.Errorf("new path on another day: %d values stored, want 1", n)
	}
}

func TestIPHistoryWithoutDataIsEmptyNotNil(t *testing.T) {
	r, _ := newTestRepo(t)
	h := mustHistory(t, r, "9.9.9.9", 89)
	if h.Days == nil || h.TopPaths == nil || h.TopUserAgents == nil {
		t.Errorf("nil slices: %+v", h)
	}
	if len(h.Days)+len(h.TopPaths)+len(h.TopUserAgents) != 0 {
		t.Errorf("want empty history, got %+v", h)
	}
}

func TestIPHistoryRejectsInvalidQuery(t *testing.T) {
	r, _ := newTestRepo(t)
	if _, err := r.IPHistory("A", daysBefore(1), testDay, 0); !errors.Is(err, domain.ErrInvalidAccessQuery) {
		t.Errorf("topN 0: err = %v, want ErrInvalidAccessQuery", err)
	}
	if _, err := r.IPHistory("A", testDay, daysBefore(1), 5); !errors.Is(err, domain.ErrInvalidAccessQuery) {
		t.Errorf("from > to: err = %v, want ErrInvalidAccessQuery", err)
	}
}
