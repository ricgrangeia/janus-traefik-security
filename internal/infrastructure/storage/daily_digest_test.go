package storage

import (
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/janus-project/janus/domain"
)

var (
	locCN = domain.IPLocation{CountryCode: "CN", CountryName: "China", City: "Beijing"}
	locDE = domain.IPLocation{CountryCode: "DE", CountryName: "Germany", City: "Berlin"}
	locUS = domain.IPLocation{CountryCode: "US", CountryName: "United States", City: "Ashburn"}
)

// seedDigestDay fills D = daysBefore(1) with A–G, plus noise outside D.
func seedDigestDay(t *testing.T, r *SQLiteRepository) time.Time {
	t.Helper()
	d := daysBefore(1)
	rec := func(day time.Time, ip string, req int, loc domain.IPLocation, v domain.Verdict) domain.IPDailyAccess {
		return classified(record(day, ip, req, req, 0, 0, nil, day.Add(time.Hour), loc), v, domain.VerdictSourceRules)
	}
	mustUpsert(t, r,
		rec(d, "1.0.0.1", 50, locPT, domain.VerdictHostile),    // A
		rec(d, "1.0.0.2", 30, locPT, domain.VerdictSuspicious), // B
		rec(d, "1.0.0.3", 40, locRU, domain.VerdictHostile),    // C
		rec(d, "1.0.0.4", 10, locCN, domain.VerdictSuspicious), // D
		rec(d, "1.0.0.5", 500, locDE, domain.VerdictUnknown),   // E
		rec(d, "1.0.0.6", 20, locUS, domain.VerdictLegitimate), // F
		rec(daysBefore(2), "1.0.0.7", 5, locPT, domain.VerdictHostile),
		rec(d, "1.0.0.7", 5, locPT, domain.VerdictUnknown), // G: only UNKNOWN on D
		rec(testDay, "9.0.0.1", 99, locRU, domain.VerdictHostile),
	)
	return d
}

func mustDigest(t *testing.T, r *SQLiteRepository, day time.Time, topN, maxBlocked int) domain.DailyDigest {
	t.Helper()
	d, err := r.DailyDigest(day, topN, maxBlocked)
	if err != nil {
		t.Fatalf("DailyDigest: %v", err)
	}
	return d
}

func TestDailyDigestMatchesAccessAggregation(t *testing.T) {
	r, _ := newTestRepo(t)
	day := seedDigestDay(t, r)
	got := mustDigest(t, r, day, domain.DailyDigestTopN, domain.DailyDigestMaxBlockedIPs)

	page, total := mustList(t, r, accessQuery(day, day))
	requests := 0
	for _, it := range page {
		requests += it.Requests
	}
	if got.IPs != total || got.Requests != requests {
		t.Errorf("IPs/Requests = %d/%d, want %d/%d (access list)", got.IPs, got.Requests, total, requests)
	}
	for _, v := range domain.MaliciousVerdicts() {
		q := accessQuery(day, day)
		q.Verdict = v
		_, n := mustList(t, r, q)
		if got.IPsByVerdict[v] != n {
			t.Errorf("IPsByVerdict[%s] = %d, want %d (access list)", v, got.IPsByVerdict[v], n)
		}
	}
	countries := mustAccessMap(t, r, day, day, domain.AccessMapTopCities).Countries
	if !reflect.DeepEqual(got.TopCountries, countries[:min(domain.DailyDigestTopN, len(countries))]) {
		t.Errorf("TopCountries = %+v, want %+v (access map)", got.TopCountries, countries)
	}

	if got.IPs != 7 || got.IPsByVerdict[domain.VerdictHostile] != 2 || got.IPsByVerdict[domain.VerdictSuspicious] != 2 {
		t.Errorf("IPs %d, HOSTILE %d, SUSPICIOUS %d; want 7, 2, 2",
			got.IPs, got.IPsByVerdict[domain.VerdictHostile], got.IPsByVerdict[domain.VerdictSuspicious])
	}
	var codes []string
	for _, c := range got.TopCountries {
		codes = append(codes, c.CountryCode)
	}
	if !reflect.DeepEqual(codes, []string{"PT", "CN", "RU"}) || got.TopCountries[0].IPs != 2 {
		t.Errorf("TopCountries = %+v, want PT(2), CN(1), RU(1)", got.TopCountries)
	}
	assertIPs(t, "TopIPs", got.TopIPs, "1.0.0.1", "1.0.0.3", "1.0.0.2", "1.0.0.4")
	if !got.Day.Equal(day) {
		t.Errorf("Day = %v, want %v", got.Day, day)
	}
}

func TestDailyDigestTopN(t *testing.T) {
	r, _ := newTestRepo(t)
	day := seedDigestDay(t, r)
	got := mustDigest(t, r, day, 2, domain.DailyDigestMaxBlockedIPs)
	assertIPs(t, "TopIPs", got.TopIPs, "1.0.0.1", "1.0.0.3")
	if len(got.TopCountries) != 2 {
		t.Errorf("TopCountries = %+v, want 2", got.TopCountries)
	}
}

func TestDailyDigestBlockedIPs(t *testing.T) {
	r, _ := newTestRepo(t)
	day := daysBefore(1)
	add := func(ip string, action domain.ShieldAction, at time.Time) {
		t.Helper()
		if err := r.AddShieldEvent(domain.ShieldEvent{IP: ip, Action: action, Origin: domain.ShieldOriginManual, At: at}); err != nil {
			t.Fatalf("AddShieldEvent: %v", err)
		}
	}
	add("10.0.0.1", domain.ShieldActionBlock, day.Add(time.Hour))     // X
	add("10.0.0.2", domain.ShieldActionBlock, day.Add(5*time.Hour))   // Y
	add("10.0.0.1", domain.ShieldActionBlock, day.Add(9*time.Hour))   // X again
	add("10.0.0.3", domain.ShieldActionUnblock, day.Add(2*time.Hour)) // Z: unblock only
	add("10.0.0.4", domain.ShieldActionBlock, day.Add(-time.Second))  // W: day before
	add("10.0.0.4", domain.ShieldActionBlock, day.AddDate(0, 0, 1))   // W: day after

	got := mustDigest(t, r, day, domain.DailyDigestTopN, domain.DailyDigestMaxBlockedIPs)
	if !reflect.DeepEqual(got.BlockedIPs, []string{"10.0.0.1", "10.0.0.2"}) || got.BlockedTotal != 2 {
		t.Errorf("blocked = %v (total %d), want [10.0.0.1 10.0.0.2] (total 2)", got.BlockedIPs, got.BlockedTotal)
	}
	got = mustDigest(t, r, day, domain.DailyDigestTopN, 1)
	if !reflect.DeepEqual(got.BlockedIPs, []string{"10.0.0.1"}) || got.BlockedTotal != 2 {
		t.Errorf("blocked (max 1) = %v (total %d), want [10.0.0.1] (total 2)", got.BlockedIPs, got.BlockedTotal)
	}
}

func TestDailyDigestEmptyDay(t *testing.T) {
	r, _ := newTestRepo(t)
	got := mustDigest(t, r, daysBefore(1), domain.DailyDigestTopN, domain.DailyDigestMaxBlockedIPs)
	if got.IPs != 0 || got.Requests != 0 || got.BlockedTotal != 0 {
		t.Errorf("empty day = %+v, want zeros", got)
	}
	if got.IPsByVerdict == nil || got.TopCountries == nil || got.TopIPs == nil || got.BlockedIPs == nil {
		t.Errorf("empty day has nil slices or map: %+v", got)
	}
	if len(got.IPsByVerdict)+len(got.TopCountries)+len(got.TopIPs)+len(got.BlockedIPs) != 0 {
		t.Errorf("empty day not empty: %+v", got)
	}
}

func TestDailyDigestInvalidLimits(t *testing.T) {
	r, _ := newTestRepo(t)
	for name, c := range map[string][2]int{"topN 0": {0, 1}, "maxBlocked 0": {1, 0}} {
		if _, err := r.DailyDigest(testDay, c[0], c[1]); !errors.Is(err, domain.ErrInvalidAccessQuery) {
			t.Errorf("%s: err = %v, want ErrInvalidAccessQuery", name, err)
		}
	}
}

func TestDailyDigestLogSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "janus.db")
	r := openTestRepo(t, path)
	if _, sent, err := r.LastDigestDay(); err != nil || sent {
		t.Fatalf("new DB: sent = %v, err = %v; want false, nil", sent, err)
	}
	d := daysBefore(1)
	now := testDay.Add(time.Hour)
	for _, day := range []time.Time{d, d, d.AddDate(0, 0, -3)} {
		if err := r.MarkDigestSent(day, now); err != nil {
			t.Fatalf("MarkDigestSent(%v): %v", day, err)
		}
	}
	r.Close()

	r = openTestRepo(t, path)
	defer r.Close()
	last, sent, err := r.LastDigestDay()
	if err != nil || !sent || !last.Equal(d) {
		t.Errorf("LastDigestDay = (%v, %v, %v), want (%v, true, nil)", last, sent, err, d)
	}
}
