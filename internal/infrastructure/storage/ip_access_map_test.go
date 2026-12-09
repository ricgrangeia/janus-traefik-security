package storage

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/janus-project/janus/domain"
)

var (
	mapLisbon = domain.IPLocation{CountryCode: "PT", CountryName: "Portugal", City: "Lisbon", Latitude: 38.72, Longitude: -9.14}
	mapPorto  = domain.IPLocation{CountryCode: "PT", CountryName: "Portugal", City: "Porto", Latitude: 41.15, Longitude: -8.61}
	mapMoscow = domain.IPLocation{CountryCode: "RU", CountryName: "Russia", City: "Moscow", Latitude: 55.75, Longitude: 37.62}
	mapCN     = domain.IPLocation{CountryCode: "CN", CountryName: "China"}
	mapUS     = domain.IPLocation{CountryCode: "US", CountryName: "United States", City: "Austin", Latitude: 30.27, Longitude: -97.74}
	mapBerlin = domain.IPLocation{CountryCode: "DE", CountryName: "Germany", City: "Berlin", Latitude: 52.52, Longitude: 13.40}
	mapFR     = domain.IPLocation{CountryCode: "FR", CountryName: "France", City: "Paris", Latitude: 48.86, Longitude: 2.35}
)

func seedAccessMap(t *testing.T, r *SQLiteRepository) {
	t.Helper()
	ts := testDay.Add(time.Hour)
	day := func(d time.Time, ip string, req int, loc domain.IPLocation, v domain.Verdict) domain.IPDailyAccess {
		return classified(record(d, ip, req, req, 0, 0, nil, ts, loc), v, domain.VerdictSourceRules)
	}
	mustUpsert(t, r,
		day(testDay, "1.0.0.1", 10, mapLisbon, domain.VerdictHostile),
		day(testDay, "1.0.0.2", 5, mapLisbon, domain.VerdictSuspicious),
		day(testDay, "1.0.0.3", 100, mapPorto, domain.VerdictUnknown),
		day(testDay, "1.0.0.4", 50, mapMoscow, domain.VerdictHostile),
		day(testDay, "1.0.0.5", 7, mapCN, domain.VerdictHostile),
		day(testDay, "1.0.0.6", 70, mapUS, domain.VerdictLegitimate),
		// The most severe verdict of the period counts, not the latest.
		day(daysBefore(1), "1.0.0.7", 4, mapBerlin, domain.VerdictSuspicious),
		day(testDay, "1.0.0.7", 4, mapBerlin, domain.VerdictUnknown),
		// Outside [D-2, D].
		day(daysBefore(5), "1.0.0.8", 9, mapFR, domain.VerdictHostile),
	)
}

func mustAccessMap(t *testing.T, r *SQLiteRepository, from, to time.Time, top int) domain.AccessMap {
	t.Helper()
	m, err := r.AccessMap(from, to, top)
	if err != nil {
		t.Fatalf("AccessMap: %v", err)
	}
	return m
}

func TestAccessMapCountsOnlyMaliciousIPs(t *testing.T) {
	r, _ := newTestRepo(t)
	seedAccessMap(t, r)

	m := mustAccessMap(t, r, daysBefore(2), testDay, 2)
	wantCountries := []domain.CountryAccess{
		{CountryCode: "PT", CountryName: "Portugal", IPs: 2, Requests: 15},
		{CountryCode: "CN", CountryName: "China", IPs: 1, Requests: 7},
		{CountryCode: "DE", CountryName: "Germany", IPs: 1, Requests: 8},
		{CountryCode: "RU", CountryName: "Russia", IPs: 1, Requests: 50},
	}
	if !reflect.DeepEqual(m.Countries, wantCountries) {
		t.Errorf("Countries = %+v, want %+v", m.Countries, wantCountries)
	}
	wantCities := []domain.CityAccess{
		{CountryCode: "PT", CountryName: "Portugal", City: "Lisbon", Latitude: 38.72, Longitude: -9.14, IPs: 2, Requests: 15},
		{CountryCode: "RU", CountryName: "Russia", City: "Moscow", Latitude: 55.75, Longitude: 37.62, IPs: 1, Requests: 50},
	}
	if !reflect.DeepEqual(m.Cities, wantCities) {
		t.Errorf("Cities = %+v, want %+v", m.Cities, wantCities)
	}
}

func TestAccessMapTopCities(t *testing.T) {
	r, _ := newTestRepo(t)
	seedAccessMap(t, r)

	m := mustAccessMap(t, r, daysBefore(2), testDay, domain.AccessMapTopCities)
	var got []string
	for _, c := range m.Cities {
		got = append(got, c.City)
	}
	if want := []string{"Lisbon", "Moscow", "Berlin"}; !reflect.DeepEqual(got, want) {
		t.Errorf("cities = %v, want %v", got, want)
	}
}

func TestAccessMapRejectsInvalidQuery(t *testing.T) {
	r, _ := newTestRepo(t)
	cases := map[string]struct {
		from, to time.Time
		top      int
	}{
		"top cities 0":  {testDay, testDay, 0},
		"from after to": {testDay.AddDate(0, 0, 1), testDay, domain.AccessMapTopCities},
	}
	for label, c := range cases {
		if _, err := r.AccessMap(c.from, c.to, c.top); !errors.Is(err, domain.ErrInvalidAccessQuery) {
			t.Errorf("%s: err = %v, want ErrInvalidAccessQuery", label, err)
		}
	}
}

func TestAccessMapEmptyPeriod(t *testing.T) {
	r, _ := newTestRepo(t)
	seedAccessMap(t, r)

	m := mustAccessMap(t, r, daysBefore(30), daysBefore(20), domain.AccessMapTopCities)
	if m.Countries == nil || m.Cities == nil || len(m.Countries) != 0 || len(m.Cities) != 0 {
		t.Errorf("AccessMap = %+v, want empty non-nil slices", m)
	}
}
