package storage

import (
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/janus-project/janus/domain"
)

var spikeHour = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

func hourlyRow(hour time.Time, dim domain.TrafficDimension, key, label string, n int) domain.HourlyTraffic {
	return domain.HourlyTraffic{Hour: hour, Dimension: dim, Key: key, Label: label, Requests: n}
}

func mustAddHourly(t *testing.T, r *SQLiteRepository, rows ...domain.HourlyTraffic) {
	t.Helper()
	if err := r.AddHourlyTraffic(rows); err != nil {
		t.Fatalf("AddHourlyTraffic: %v", err)
	}
}

func TestAddHourlyTrafficSums(t *testing.T) {
	r, _ := newTestRepo(t)
	mustAddHourly(t, r, hourlyRow(spikeHour, domain.TrafficDimensionCountry, "RU", "Russia", 100))
	mustAddHourly(t, r, hourlyRow(spikeHour, domain.TrafficDimensionCountry, "RU", "X", 150))

	got, err := r.HourlyComparison(spikeHour, domain.SpikeBaselineDays)
	if err != nil {
		t.Fatalf("HourlyComparison: %v", err)
	}
	want := []domain.HourlyComparison{{Dimension: domain.TrafficDimensionCountry, Key: "RU", Label: "Russia", Requests: 250}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestHourlyComparison(t *testing.T) {
	r, _ := newTestRepo(t)
	rows := []domain.HourlyTraffic{
		hourlyRow(spikeHour, domain.TrafficDimensionCountry, "RU", "Russia", 250),
		hourlyRow(spikeHour.AddDate(0, 0, -8), domain.TrafficDimensionCountry, "RU", "Russia", 1000),
		hourlyRow(spikeHour.Add(-time.Hour), domain.TrafficDimensionCountry, "RU", "Russia", 500),
		hourlyRow(spikeHour, domain.TrafficDimensionASN, "12389", "Rostelecom", 250),
		hourlyRow(spikeHour.AddDate(0, 0, -1), domain.TrafficDimensionCountry, "PT", "Portugal", 300),
	}
	for i := 1; i <= 7; i++ {
		rows = append(rows, hourlyRow(spikeHour.AddDate(0, 0, -i), domain.TrafficDimensionCountry, "RU", "Russia", 10))
	}
	mustAddHourly(t, r, rows...)

	got, err := r.HourlyComparison(spikeHour, 7)
	if err != nil {
		t.Fatalf("HourlyComparison: %v", err)
	}
	want := []domain.HourlyComparison{
		{Dimension: domain.TrafficDimensionASN, Key: "12389", Label: "Rostelecom", Requests: 250, BaselineTotal: 0},
		{Dimension: domain.TrafficDimensionCountry, Key: "RU", Label: "Russia", Requests: 250, BaselineTotal: 70},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}

	if _, err := r.HourlyComparison(spikeHour, 0); !errors.Is(err, domain.ErrInvalidAccessQuery) {
		t.Errorf("baselineDays 0: err = %v, want ErrInvalidAccessQuery", err)
	}
}

func TestPurgeHourlyTrafficBefore(t *testing.T) {
	r, _ := newTestRepo(t)
	cutoff := spikeHour.AddDate(0, 0, -8)
	mustAddHourly(t, r,
		hourlyRow(cutoff.Add(-time.Hour), domain.TrafficDimensionCountry, "RU", "Russia", 1),
		hourlyRow(cutoff, domain.TrafficDimensionCountry, "RU", "Russia", 1),
		hourlyRow(spikeHour, domain.TrafficDimensionCountry, "RU", "Russia", 1),
	)
	n, err := r.PurgeHourlyTrafficBefore(cutoff)
	if err != nil || n != 1 {
		t.Errorf("PurgeHourlyTrafficBefore = %d, %v; want 1, nil", n, err)
	}
}

func TestSpikeAlertsSurviveReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "janus.db")
	r := openTestRepo(t, path)
	now := spikeHour.Add(30 * time.Minute)
	alert := func(at time.Time, key string) domain.SpikeAlert {
		return domain.SpikeAlert{
			Dimension: domain.TrafficDimensionCountry, Key: key, Label: "Label " + key,
			Hour: spikeHour, Requests: 250, Baseline: 10.0, At: at,
		}
	}
	old := alert(now.Add(-2*time.Hour), "CN")
	mid := alert(now.Add(-30*time.Minute), "RU")
	newest := alert(now.Add(-5*time.Minute), "JP")
	newest.Dimension = domain.TrafficDimensionASN
	for _, a := range []domain.SpikeAlert{old, mid, newest} {
		if err := r.AddSpikeAlert(a); err != nil {
			t.Fatalf("AddSpikeAlert: %v", err)
		}
	}
	want := []domain.SpikeAlert{newest, mid}

	check := func(r *SQLiteRepository) {
		t.Helper()
		got, err := r.SpikeAlertsSince(now.Add(-time.Hour))
		if err != nil {
			t.Fatalf("SpikeAlertsSince: %v", err)
		}
		if len(got) != len(want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
		for i := range want {
			g, w := got[i], want[i]
			if g.Dimension != w.Dimension || g.Key != w.Key || g.Label != w.Label || !g.Hour.Equal(w.Hour) ||
				g.Requests != w.Requests || g.Baseline != w.Baseline || !g.At.Equal(w.At) {
				t.Errorf("alert %d = %+v, want %+v", i, g, w)
			}
		}
	}
	check(r)
	r.Close()

	r = openTestRepo(t, path)
	defer r.Close()
	check(r)

	n, err := r.PurgeSpikeAlertsBefore(now.Add(-time.Hour))
	if err != nil || n != 1 {
		t.Errorf("PurgeSpikeAlertsBefore = %d, %v; want 1, nil", n, err)
	}
}

func TestSpikeAlertsSinceEmpty(t *testing.T) {
	r, _ := newTestRepo(t)
	got, err := r.SpikeAlertsSince(spikeHour)
	if err != nil || got == nil || len(got) != 0 {
		t.Errorf("SpikeAlertsSince = %#v, %v; want empty non-nil slice", got, err)
	}
}
