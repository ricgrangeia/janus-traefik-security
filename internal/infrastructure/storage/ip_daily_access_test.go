package storage

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/janus-project/janus/domain"
)

var testDay = time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)

func openTestRepo(t *testing.T, path string) *SQLiteRepository {
	t.Helper()
	r, err := NewSQLiteRepository(path)
	if err != nil {
		t.Fatalf("open repo: %v", err)
	}
	return r
}

func newTestRepo(t *testing.T) (*SQLiteRepository, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "janus.db")
	r := openTestRepo(t, path)
	t.Cleanup(func() { r.Close() })
	return r, path
}

func record(day time.Time, ip string, req, c2, c4, c5 int, routers map[string]int, lastSeen time.Time, loc domain.IPLocation) domain.IPDailyAccess {
	return domain.IPDailyAccess{
		IPDayTraffic: domain.IPDayTraffic{
			Day: day, IP: ip, Requests: req, Count2xx: c2, Count4xx: c4, Count5xx: c5,
			Routers: routers, LastSeen: lastSeen,
		},
		Location: loc,
	}
}

func mustUpsert(t *testing.T, r *SQLiteRepository, recs ...domain.IPDailyAccess) {
	t.Helper()
	if err := r.UpsertDaily(recs); err != nil {
		t.Fatalf("UpsertDaily: %v", err)
	}
}

func mustDaily(t *testing.T, r *SQLiteRepository, day time.Time) []domain.IPDailyAccess {
	t.Helper()
	rows, err := r.DailyAccess(day)
	if err != nil {
		t.Fatalf("DailyAccess: %v", err)
	}
	return rows
}

func TestUpsertDailySumsTotalsAndTracksTopRouter(t *testing.T) {
	r, _ := newTestRepo(t)
	early := testDay.Add(10 * time.Hour)
	late := testDay.Add(11 * time.Hour)

	mustUpsert(t, r, record(testDay, "1.2.3.4", 4, 3, 1, 0, map[string]int{"A": 4}, late, domain.IPLocation{}))
	rows := mustDaily(t, r, testDay)
	if len(rows) != 1 || rows[0].TopRouter != "A" {
		t.Fatalf("after first upsert: %+v, want one row with top router A", rows)
	}

	mustUpsert(t, r, record(testDay, "1.2.3.4", 5, 0, 0, 5, map[string]int{"B": 5}, early, domain.IPLocation{}))
	rows = mustDaily(t, r, testDay)
	if len(rows) != 1 {
		t.Fatalf("got %d rows, want 1", len(rows))
	}
	got := rows[0]
	if got.Requests != 9 || got.Count2xx != 3 || got.Count4xx != 1 || got.Count5xx != 5 {
		t.Errorf("totals = %d/%d/%d/%d, want 9/3/1/5", got.Requests, got.Count2xx, got.Count4xx, got.Count5xx)
	}
	if !got.LastSeen.Equal(late) {
		t.Errorf("LastSeen = %v, want %v", got.LastSeen, late)
	}
	if got.TopRouter != "B" {
		t.Errorf("TopRouter = %q, want B after accumulating 5 vs 4", got.TopRouter)
	}
	if !got.Day.Equal(testDay) {
		t.Errorf("Day = %v, want %v", got.Day, testDay)
	}
}

func TestUpsertDailyKeepsFirstLocation(t *testing.T) {
	r, _ := newTestRepo(t)
	first := domain.IPLocation{CountryCode: "PT", CountryName: "Portugal", City: "Lisbon", Latitude: 38.7, Longitude: -9.1, ASN: 3243, ASNOrg: "MEO"}
	other := domain.IPLocation{CountryCode: "US", CountryName: "United States", City: "Austin", Latitude: 30.2, Longitude: -97.7, ASN: 7922, ASNOrg: "Comcast"}
	ts := testDay.Add(time.Hour)

	mustUpsert(t, r, record(testDay, "1.2.3.4", 1, 1, 0, 0, nil, ts, first))
	mustUpsert(t, r, record(testDay, "1.2.3.4", 1, 1, 0, 0, nil, ts, domain.IPLocation{}))
	mustUpsert(t, r, record(testDay, "1.2.3.4", 1, 1, 0, 0, nil, ts, other))

	rows := mustDaily(t, r, testDay)
	if len(rows) != 1 || rows[0].Location != first {
		t.Fatalf("location = %+v, want %+v", rows, first)
	}
	if rows[0].Requests != 3 {
		t.Errorf("Requests = %d, want 3", rows[0].Requests)
	}
}

func TestUpsertDailyManyIPsAndDays(t *testing.T) {
	r, _ := newTestRepo(t)
	next := testDay.AddDate(0, 0, 1)
	ts := testDay.Add(time.Hour)

	mustUpsert(t, r,
		record(testDay, "1.1.1.1", 5, 5, 0, 0, nil, ts, domain.IPLocation{}),
		record(testDay, "2.2.2.2", 2, 0, 2, 0, nil, ts, domain.IPLocation{}),
		record(next, "1.1.1.1", 1, 0, 0, 1, nil, ts.AddDate(0, 0, 1), domain.IPLocation{}),
		record(next, "3.3.3.3", 7, 7, 0, 0, nil, ts.AddDate(0, 0, 1), domain.IPLocation{}),
	)

	day1 := mustDaily(t, r, testDay)
	if len(day1) != 2 || day1[0].IP != "1.1.1.1" || day1[0].Requests != 5 || day1[1].IP != "2.2.2.2" || day1[1].Count4xx != 2 {
		t.Errorf("day 1 = %+v", day1)
	}
	day2 := mustDaily(t, r, next)
	if len(day2) != 2 || day2[0].IP != "3.3.3.3" || day2[0].Requests != 7 || day2[1].IP != "1.1.1.1" || day2[1].Count5xx != 1 {
		t.Errorf("day 2 = %+v", day2)
	}
}

func TestDailyAccessSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "janus.db")
	r := openTestRepo(t, path)
	ts := testDay.Add(time.Hour)
	mustUpsert(t, r, record(testDay, "1.2.3.4", 3, 3, 0, 0, map[string]int{"A": 3}, ts, domain.IPLocation{CountryCode: "PT"}))
	before := mustDaily(t, r, testDay)
	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	r = openTestRepo(t, path)
	defer r.Close()
	after := mustDaily(t, r, testDay)
	if len(after) != 1 || len(before) != 1 || after[0].Requests != before[0].Requests ||
		after[0].TopRouter != before[0].TopRouter || after[0].Location != before[0].Location ||
		!after[0].LastSeen.Equal(before[0].LastSeen) {
		t.Errorf("after reopen = %+v, before = %+v", after, before)
	}
}

func TestPurgeBeforeKeepsCutoffDay(t *testing.T) {
	r, _ := newTestRepo(t)
	today := domain.DayOf(time.Now())
	cutoff := today.AddDate(0, 0, -90)
	expired := today.AddDate(0, 0, -91)
	routers := map[string]int{"A": 1}

	paths, uas := map[string]int{"/": 1}, map[string]int{"curl": 1}
	mustUpsert(t, r,
		withDetails(record(expired, "1.1.1.1", 1, 1, 0, 0, routers, expired, domain.IPLocation{}), paths, uas),
		withDetails(record(cutoff, "1.1.1.1", 1, 1, 0, 0, routers, cutoff, domain.IPLocation{}), paths, uas),
		record(today, "1.1.1.1", 1, 1, 0, 0, routers, today, domain.IPLocation{}),
	)
	for _, d := range []time.Time{expired, cutoff} {
		mustAddShieldEvent(t, r, domain.ShieldEvent{IP: "1.1.1.1", Action: domain.ShieldActionBlock,
			Origin: domain.ShieldOriginManual, At: d.Add(time.Hour)})
	}

	n, err := r.PurgeBefore(cutoff)
	if err != nil || n != 1 {
		t.Fatalf("PurgeBefore = %d, %v; want 1, nil", n, err)
	}
	if rows := mustDaily(t, r, expired); len(rows) != 0 {
		t.Errorf("expired day still has %d rows", len(rows))
	}
	for _, d := range []time.Time{cutoff, today} {
		if rows := mustDaily(t, r, d); len(rows) != 1 {
			t.Errorf("day %s has %d rows, want 1", d.Format(dayLayout), len(rows))
		}
	}
	var routerRows int
	if err := r.db.QueryRow(`SELECT COUNT(*) FROM ip_daily_routers WHERE day = ?`, expired.Format(dayLayout)).Scan(&routerRows); err != nil {
		t.Fatalf("count routers: %v", err)
	}
	if routerRows != 0 {
		t.Errorf("ip_daily_routers still has %d rows for the expired day", routerRows)
	}
	for _, c := range []struct {
		query string
		day   time.Time
		want  int
	}{
		{`SELECT COUNT(*) FROM ip_daily_details WHERE day = ?`, expired, 0},
		{`SELECT COUNT(*) FROM ip_daily_details WHERE day = ?`, cutoff, 2},
		{`SELECT COUNT(*) FROM shield_events WHERE substr(at, 1, 10) = ?`, expired, 0},
		{`SELECT COUNT(*) FROM shield_events WHERE substr(at, 1, 10) = ?`, cutoff, 1},
	} {
		var n int
		if err := r.db.QueryRow(c.query, c.day.Format(dayLayout)).Scan(&n); err != nil {
			t.Fatalf("%s: %v", c.query, err)
		}
		if n != c.want {
			t.Errorf("%s [%s] = %d, want %d", c.query, c.day.Format(dayLayout), n, c.want)
		}
	}
}

func TestUpsertDailyReplacesClassification(t *testing.T) {
	r, _ := newTestRepo(t)
	ts := testDay.Add(time.Hour)
	first := record(testDay, "1.2.3.4", 2, 0, 2, 0, nil, ts, domain.IPLocation{})
	first.Classification = domain.Classification{Verdict: domain.VerdictSuspicious, Source: domain.VerdictSourceRules}
	second := record(testDay, "1.2.3.4", 3, 1, 2, 0, nil, ts, domain.IPLocation{})
	second.Classification = domain.Classification{Verdict: domain.VerdictHostile, Source: domain.VerdictSourceRules}

	mustUpsert(t, r, first)
	mustUpsert(t, r, second)

	rows := mustDaily(t, r, testDay)
	want := domain.Classification{Verdict: domain.VerdictHostile, Source: domain.VerdictSourceRules}
	if len(rows) != 1 || rows[0].Classification != want {
		t.Fatalf("rows = %+v, want one row with %+v", rows, want)
	}
	if rows[0].Requests != 5 || rows[0].Count2xx != 1 || rows[0].Count4xx != 4 {
		t.Errorf("totals = %d/%d/%d, want 5/1/4", rows[0].Requests, rows[0].Count2xx, rows[0].Count4xx)
	}
}

func TestUpdateClassificationsChangesOnlyExistingRows(t *testing.T) {
	r, _ := newTestRepo(t)
	ts := testDay.Add(time.Hour)
	rules := domain.Classification{Verdict: domain.VerdictUnknown, Source: domain.VerdictSourceRules}
	a := record(testDay, "1.1.1.1", 3, 3, 0, 0, nil, ts, domain.IPLocation{})
	a.Classification = rules
	b := record(testDay, "2.2.2.2", 1, 1, 0, 0, nil, ts, domain.IPLocation{})
	b.Classification = rules
	mustUpsert(t, r, a, b)

	ai := domain.Classification{Verdict: domain.VerdictLegitimate, Source: domain.VerdictSourceAI}
	if err := r.UpdateClassifications(testDay, map[string]domain.Classification{"1.1.1.1": ai, "9.9.9.9": ai}); err != nil {
		t.Fatalf("UpdateClassifications: %v", err)
	}

	rows := mustDaily(t, r, testDay)
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want 2 (no row for the missing IP): %+v", len(rows), rows)
	}
	byIP := map[string]domain.IPDailyAccess{rows[0].IP: rows[0], rows[1].IP: rows[1]}
	if got := byIP["1.1.1.1"]; got.Classification != ai || got.Requests != 3 || got.Count2xx != 3 {
		t.Errorf("1.1.1.1 = %+v, want %+v with totals unchanged", got, ai)
	}
	if got := byIP["2.2.2.2"].Classification; got != rules {
		t.Errorf("2.2.2.2 classification = %+v, want %+v", got, rules)
	}
}

func TestRowsBeforeClassificationReadAsUnknownRules(t *testing.T) {
	r, _ := newTestRepo(t)
	if _, err := r.db.Exec(`INSERT INTO ip_daily_access (day, ip, requests, last_seen) VALUES (?, ?, 1, ?)`,
		testDay.Format(dayLayout), "1.2.3.4", testDay.Format(lastSeenLayout)); err != nil {
		t.Fatalf("insert: %v", err)
	}

	rows := mustDaily(t, r, testDay)
	want := domain.Classification{Verdict: domain.VerdictUnknown, Source: domain.VerdictSourceRules}
	if len(rows) != 1 || rows[0].Classification != want {
		t.Errorf("rows = %+v, want one row with %+v", rows, want)
	}
}
