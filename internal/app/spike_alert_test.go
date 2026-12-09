package app

import (
	"errors"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/janus-project/janus/domain"
	"github.com/janus-project/janus/internal/infrastructure/storage"
)

var errSpikeFake = errors.New("fake failure")

type fakeHourlyReader struct {
	comparisons []domain.HourlyComparison
}

func (f *fakeHourlyReader) HourlyComparison(time.Time, int) ([]domain.HourlyComparison, error) {
	return f.comparisons, nil
}

type fakeSpikeAlerts struct {
	alerts           []domain.SpikeAlert
	purges           []time.Time
	addErr, sinceErr error
}

func (f *fakeSpikeAlerts) AddSpikeAlert(a domain.SpikeAlert) error {
	if f.addErr != nil {
		return f.addErr
	}
	f.alerts = append(f.alerts, a)
	return nil
}

func (f *fakeSpikeAlerts) SpikeAlertsSince(since time.Time) ([]domain.SpikeAlert, error) {
	if f.sinceErr != nil {
		return nil, f.sinceErr
	}
	out := []domain.SpikeAlert{}
	for _, a := range f.alerts {
		if !a.At.Before(since) {
			out = append(out, a)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	return out, nil
}

func (f *fakeSpikeAlerts) PurgeSpikeAlertsBefore(t time.Time) (int64, error) {
	f.purges = append(f.purges, t)
	return 0, nil
}

type fakeSpikeSender struct {
	sent []domain.SpikeAlert
	err  error
}

func (f *fakeSpikeSender) SendSpikeAlert(a domain.SpikeAlert) error {
	f.sent = append(f.sent, a)
	return f.err
}

var spikeRule = domain.SpikeRule{Factor: domain.DefaultSpikeFactor, MinRequests: domain.DefaultSpikeMinRequests}

func spikeAt(h, m int) time.Time { return time.Date(2026, 12, 8, h, m, 0, 0, time.UTC) }

func country(key string, requests, baselineTotal int) domain.HourlyComparison {
	return domain.HourlyComparison{Dimension: domain.TrafficDimensionCountry, Key: key, Label: key + " name", Requests: requests, BaselineTotal: baselineTotal}
}

func newTestSpikeService(reader domain.HourlyTrafficReader, alerts domain.SpikeAlertRepository, sender SpikeSender, at *time.Time) *SpikeAlertService {
	s := NewSpikeAlertService(reader, alerts, spikeRule)
	if sender != nil {
		s.WithSender(sender)
	}
	s.now = func() time.Time { return *at }
	return s
}

func alertKeys(alerts []domain.SpikeAlert) []string {
	out := make([]string, len(alerts))
	for i, a := range alerts {
		out[i] = string(a.Dimension) + "/" + a.Key
	}
	sort.Strings(out)
	return out
}

func assertKeys(t *testing.T, what string, alerts []domain.SpikeAlert, want ...string) {
	t.Helper()
	got := alertKeys(alerts)
	sort.Strings(want)
	if len(got) != len(want) {
		t.Errorf("%s = %v, want %v", what, got, want)
		return
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%s = %v, want %v", what, got, want)
			return
		}
	}
}

func TestSpikeTickRaisesOnlySpikes(t *testing.T) {
	reader := &fakeHourlyReader{comparisons: []domain.HourlyComparison{
		country("RU", 250, 70),
		country("PT", 250, 7000),
		country("JP", 150, 0),
		country("CN", 200, 0),
	}}
	alerts, sender := &fakeSpikeAlerts{}, &fakeSpikeSender{}
	now := spikeAt(10, 5)
	newTestSpikeService(reader, alerts, sender, &now).Tick()

	assertKeys(t, "stored", alerts.alerts, "COUNTRY/RU", "COUNTRY/CN")
	assertKeys(t, "sent", sender.sent, "COUNTRY/RU", "COUNTRY/CN")
	for _, a := range alerts.alerts {
		if a.Key == "RU" && (a.Baseline != 10 || a.Requests != 250 || !a.Hour.Equal(spikeAt(10, 0)) || !a.At.Equal(now) || a.Label != "RU name") {
			t.Errorf("RU alert = %+v", a)
		}
	}
}

func TestSpikeTickCooldown(t *testing.T) {
	reader := &fakeHourlyReader{comparisons: []domain.HourlyComparison{country("RU", 250, 0)}}
	alerts, sender := &fakeSpikeAlerts{}, &fakeSpikeSender{}
	now := spikeAt(10, 5)
	s := newTestSpikeService(reader, alerts, sender, &now)

	s.Tick()
	assertKeys(t, "10:05", alerts.alerts, "COUNTRY/RU")
	for _, at := range []time.Time{spikeAt(10, 6), spikeAt(11, 4)} {
		now = at
		s.Tick()
		if len(alerts.alerts) != 1 || len(sender.sent) != 1 {
			t.Errorf("%s: alerts = %d, sent = %d; want 1, 1", at.Format("15:04"), len(alerts.alerts), len(sender.sent))
		}
	}

	t.Run("restart keeps the cooldown", func(t *testing.T) {
		at := spikeAt(10, 30)
		newTestSpikeService(reader, alerts, sender, &at).Tick()
		if len(alerts.alerts) != 1 {
			t.Errorf("alerts after restart = %d, want 1", len(alerts.alerts))
		}
	})

	t.Run("ASN with the same key is not blocked by the country", func(t *testing.T) {
		reader.comparisons = append(reader.comparisons, domain.HourlyComparison{Dimension: domain.TrafficDimensionASN, Key: "RU", Requests: 250})
		s.Tick()
		assertKeys(t, "with ASN", alerts.alerts, "COUNTRY/RU", "ASN/RU")
		reader.comparisons = reader.comparisons[:1]
	})

	now = spikeAt(11, 5)
	s.Tick()
	if len(sender.sent) != 3 || sender.sent[2].Key != "RU" || sender.sent[2].Dimension != domain.TrafficDimensionCountry ||
		!sender.sent[2].Hour.Equal(spikeAt(11, 0)) {
		t.Errorf("11:05: sent = %+v, want a 2nd COUNTRY/RU alert for 11:00", sender.sent)
	}
}

func TestSpikeTickWithoutSender(t *testing.T) {
	reader := &fakeHourlyReader{comparisons: []domain.HourlyComparison{country("RU", 250, 0)}}
	alerts := &fakeSpikeAlerts{}
	now := spikeAt(10, 5)
	newTestSpikeService(reader, alerts, nil, &now).Tick()
	assertKeys(t, "stored", alerts.alerts, "COUNTRY/RU")
}

func TestSpikeTickSendFailureIsNotRetried(t *testing.T) {
	reader := &fakeHourlyReader{comparisons: []domain.HourlyComparison{country("RU", 250, 0)}}
	alerts, sender := &fakeSpikeAlerts{}, &fakeSpikeSender{err: errSpikeFake}
	now := spikeAt(10, 5)
	s := newTestSpikeService(reader, alerts, sender, &now)
	s.Tick()
	now = spikeAt(10, 6)
	s.Tick()
	if len(alerts.alerts) != 1 || len(sender.sent) != 1 {
		t.Errorf("alerts = %d, send attempts = %d; want 1, 1", len(alerts.alerts), len(sender.sent))
	}
}

func TestSpikeTickStoreFailureDoesNotSend(t *testing.T) {
	reader := &fakeHourlyReader{comparisons: []domain.HourlyComparison{country("RU", 250, 0)}}
	alerts, sender := &fakeSpikeAlerts{addErr: errSpikeFake}, &fakeSpikeSender{}
	now := spikeAt(10, 5)
	newTestSpikeService(reader, alerts, sender, &now).Tick()
	if len(sender.sent) != 0 {
		t.Errorf("sent = %d after a failed store, want 0", len(sender.sent))
	}
}

func TestSpikeTickRecentReadFailure(t *testing.T) {
	reader := &fakeHourlyReader{comparisons: []domain.HourlyComparison{country("RU", 250, 0)}}
	alerts, sender := &fakeSpikeAlerts{sinceErr: errSpikeFake}, &fakeSpikeSender{}
	now := spikeAt(10, 5)
	newTestSpikeService(reader, alerts, sender, &now).Tick()
	if len(alerts.alerts) != 0 || len(sender.sent) != 0 {
		t.Errorf("alerts = %d, sent = %d; want 0, 0", len(alerts.alerts), len(sender.sent))
	}
}

func TestSpikeTickPurgesOncePerHour(t *testing.T) {
	alerts := &fakeSpikeAlerts{}
	now := spikeAt(10, 5)
	s := newTestSpikeService(&fakeHourlyReader{}, alerts, nil, &now)
	s.Tick()
	now = spikeAt(10, 6)
	s.Tick()
	if want := spikeAt(10, 5).AddDate(0, 0, -8); len(alerts.purges) != 1 || !alerts.purges[0].Equal(want) {
		t.Fatalf("purges = %v, want [%v]", alerts.purges, want)
	}
	now = spikeAt(11, 0)
	s.Tick()
	if len(alerts.purges) != 2 {
		t.Errorf("purges = %v, want 2", alerts.purges)
	}
}

func TestSpikeRecent(t *testing.T) {
	now := spikeAt(12, 0)
	alerts := &fakeSpikeAlerts{alerts: []domain.SpikeAlert{
		{Dimension: domain.TrafficDimensionCountry, Key: "OLD", At: now.Add(-25 * time.Hour)},
		{Dimension: domain.TrafficDimensionCountry, Key: "EARLIER", At: now.Add(-2 * time.Hour)},
		{Dimension: domain.TrafficDimensionCountry, Key: "NEW", At: now.Add(-10 * time.Minute)},
	}}
	got, err := newTestSpikeService(&fakeHourlyReader{}, alerts, nil, &now).Recent()
	if err != nil {
		t.Fatalf("Recent: %v", err)
	}
	if len(got) != 2 || got[0].Key != "NEW" || !got[0].Active || got[1].Key != "EARLIER" || got[1].Active {
		t.Errorf("Recent = %+v, want NEW (active), EARLIER (not active)", got)
	}
}

func TestSpikeAlertsEndToEnd(t *testing.T) {
	path := filepath.Join(t.TempDir(), "janus.db")
	repo, err := storage.NewSQLiteRepository(path)
	if err != nil {
		t.Fatal(err)
	}
	h10 := spikeAt(10, 0)
	var base []domain.HourlyTraffic
	for i := 1; i <= domain.SpikeBaselineDays; i++ {
		base = append(base, domain.HourlyTraffic{Hour: h10.AddDate(0, 0, -i), Dimension: domain.TrafficDimensionCountry, Key: "RU", Label: "Russia", Requests: 10})
	}
	if err := repo.AddHourlyTraffic(base); err != nil {
		t.Fatal(err)
	}

	locate := func(string) domain.IPLocation {
		return domain.IPLocation{CountryCode: "RU", CountryName: "Russia", ASN: 12389, ASNOrg: "Rostelecom"}
	}
	rec := NewAccessSummaryRecorder(repo, locate, 90).WithHourlyTraffic(repo)
	tr := domain.IPDayTraffic{Day: domain.DayOf(h10), IP: "203.0.113.1"}
	for i := 0; i < 250; i++ {
		tr.Add(200, "web", "/", "", h10.Add(time.Duration(i)*time.Second))
	}
	rec.Record([]domain.IPDayTraffic{tr})

	sender := &fakeSpikeSender{}
	now := spikeAt(10, 10)
	s := newTestSpikeService(repo, repo, sender, &now)
	s.Tick()
	assertKeys(t, "sent at 10:10", sender.sent, "COUNTRY/RU", "ASN/12389")
	now = spikeAt(10, 11)
	s.Tick()
	if len(sender.sent) != 2 {
		t.Errorf("sent after 10:11 = %d, want 2", len(sender.sent))
	}
	repo.Close()

	repo, err = storage.NewSQLiteRepository(path)
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	now = spikeAt(10, 20)
	newTestSpikeService(repo, repo, sender, &now).Tick()
	stored, err := repo.SpikeAlertsSince(h10)
	if err != nil {
		t.Fatal(err)
	}
	if len(sender.sent) != 2 || len(stored) != 2 {
		t.Errorf("after restart: sent = %d, stored = %d; want 2, 2", len(sender.sent), len(stored))
	}
}
