package app

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/janus-project/janus/domain"
	"github.com/janus-project/janus/internal/infrastructure/logs"
	"github.com/janus-project/janus/internal/infrastructure/storage"
)

type fakeAccessRepo struct {
	batches     [][]domain.IPDailyAccess
	failNext    bool
	purgeBefore time.Time
	stored      []domain.IPDailyAccess // rows returned by DailyAccess
	updates     []map[string]domain.Classification

	hourly            [][]domain.HourlyTraffic // one entry per AddHourlyTraffic call
	hourlyPurgeBefore time.Time
}

func (f *fakeAccessRepo) AddHourlyTraffic(rows []domain.HourlyTraffic) error {
	f.hourly = append(f.hourly, rows)
	return nil
}

func (f *fakeAccessRepo) PurgeHourlyTrafficBefore(hour time.Time) (int64, error) {
	f.hourlyPurgeBefore = hour
	return 0, nil
}

func (f *fakeAccessRepo) UpsertDaily(records []domain.IPDailyAccess) error {
	if f.failNext {
		f.failNext = false
		return errors.New("disk full")
	}
	f.batches = append(f.batches, records)
	return nil
}

func (f *fakeAccessRepo) PurgeBefore(day time.Time) (int64, error) {
	f.purgeBefore = day
	return 0, nil
}

func (f *fakeAccessRepo) DailyAccess(time.Time) ([]domain.IPDailyAccess, error) { return f.stored, nil }

func (f *fakeAccessRepo) UpdateClassifications(_ time.Time, changes map[string]domain.Classification) error {
	f.updates = append(f.updates, changes)
	return nil
}

// lastClass is the classification sent in the last upsert for ip.
func (f *fakeAccessRepo) lastClass(t *testing.T, ip string) domain.Classification {
	t.Helper()
	for i := len(f.batches) - 1; i >= 0; i-- {
		for _, r := range f.batches[i] {
			if r.IP == ip {
				return r.Classification
			}
		}
	}
	t.Fatalf("no upsert for %s", ip)
	return domain.Classification{}
}

type countingLocator map[string]int

func (c countingLocator) locate(ip string) domain.IPLocation {
	c[ip]++
	return domain.IPLocation{CountryCode: "PT"}
}

var recorderDay = time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)

func traffic(day time.Time, ip string) []domain.IPDayTraffic {
	return []domain.IPDayTraffic{{Day: day, IP: ip, Requests: 1, Count2xx: 1, LastSeen: day.Add(time.Hour)}}
}

func TestRecordLocatesOncePerDay(t *testing.T) {
	repo := &fakeAccessRepo{}
	calls := countingLocator{}
	rec := NewAccessSummaryRecorder(repo, calls.locate, 90)

	for i := 0; i < 3; i++ {
		rec.Record(traffic(recorderDay, "1.2.3.4"))
	}
	if calls["1.2.3.4"] != 1 {
		t.Fatalf("locator called %d times on the same day, want 1", calls["1.2.3.4"])
	}
	if got := repo.batches[0][0].Location.CountryCode; got != "PT" {
		t.Errorf("first record location = %q, want PT", got)
	}
	if got := repo.batches[1][0].Location; got != (domain.IPLocation{}) {
		t.Errorf("later record location = %+v, want empty", got)
	}

	rec.Record(traffic(recorderDay.AddDate(0, 0, 1), "1.2.3.4"))
	if calls["1.2.3.4"] != 2 {
		t.Errorf("locator called %d times after a new day, want 2", calls["1.2.3.4"])
	}
}

func TestRecordLocatesAgainAfterWriteFailure(t *testing.T) {
	repo := &fakeAccessRepo{failNext: true}
	calls := countingLocator{}
	rec := NewAccessSummaryRecorder(repo, calls.locate, 90)

	rec.Record(traffic(recorderDay, "1.2.3.4"))
	rec.Record(traffic(recorderDay, "1.2.3.4"))
	if calls["1.2.3.4"] != 2 {
		t.Errorf("locator called %d times, want 2 after a failed write", calls["1.2.3.4"])
	}
}

var (
	rulesUnknown    = domain.Classification{Verdict: domain.VerdictUnknown, Source: domain.VerdictSourceRules}
	rulesSuspicious = domain.Classification{Verdict: domain.VerdictSuspicious, Source: domain.VerdictSourceRules}
	rulesHostile    = domain.Classification{Verdict: domain.VerdictHostile, Source: domain.VerdictSourceRules}
	rulesLegitimate = domain.Classification{Verdict: domain.VerdictLegitimate, Source: domain.VerdictSourceRules}
	aiLegitimate    = domain.Classification{Verdict: domain.VerdictLegitimate, Source: domain.VerdictSourceAI}
	aiHostile       = domain.Classification{Verdict: domain.VerdictHostile, Source: domain.VerdictSourceAI}
)

func scanTraffic(day time.Time, ip string) []domain.IPDayTraffic {
	b := traffic(day, ip)
	b[0].ScanProbe = true
	return b
}

func ipSet(ips ...string) func(string) bool {
	return func(ip string) bool {
		for _, x := range ips {
			if x == ip {
				return true
			}
		}
		return false
	}
}

func assertClass(t *testing.T, step string, got, want domain.Classification) {
	t.Helper()
	if got != want {
		t.Errorf("%s: classification = %+v, want %+v", step, got, want)
	}
}

func TestRecordRulesOnlyRaise(t *testing.T) {
	repo := &fakeAccessRepo{}
	blocked := false
	rec := NewAccessSummaryRecorder(repo, countingLocator{}.locate, 90).
		WithClassifierInputs(nil, func(string) bool { return blocked })

	rec.Record(scanTraffic(recorderDay, "1.2.3.4"))
	assertClass(t, "scan", repo.lastClass(t, "1.2.3.4"), rulesSuspicious)
	rec.Record(traffic(recorderDay, "1.2.3.4"))
	assertClass(t, "quiet cycle", repo.lastClass(t, "1.2.3.4"), rulesSuspicious)
	blocked = true
	rec.Record(traffic(recorderDay, "1.2.3.4"))
	assertClass(t, "blocked", repo.lastClass(t, "1.2.3.4"), rulesHostile)
}

func TestRecordErrorRateUsesDayTotals(t *testing.T) {
	repo := &fakeAccessRepo{}
	rec := NewAccessSummaryRecorder(repo, countingLocator{}.locate, 90)
	errs := []domain.IPDayTraffic{{Day: recorderDay, IP: "1.2.3.4", Requests: 10, Count4xx: 10, LastSeen: recorderDay}}

	rec.Record(errs)
	assertClass(t, "10 requests", repo.lastClass(t, "1.2.3.4"), rulesUnknown)
	rec.Record(errs)
	assertClass(t, "20 requests", repo.lastClass(t, "1.2.3.4"), rulesSuspicious)
}

func TestRecordKeepsAIVerdict(t *testing.T) {
	repo := &fakeAccessRepo{}
	rec := NewAccessSummaryRecorder(repo, countingLocator{}.locate, 90)

	rec.Record(traffic(recorderDay, "1.2.3.4"))
	rec.RecordAIVerdicts(recorderDay.Add(time.Hour), map[string]domain.Verdict{"1.2.3.4": domain.VerdictLegitimate})
	if len(repo.updates) != 1 {
		t.Fatalf("UpdateClassifications called %d times, want 1", len(repo.updates))
	}
	assertClass(t, "AI update", repo.updates[0]["1.2.3.4"], aiLegitimate)

	rec.Record(scanTraffic(recorderDay, "1.2.3.4"))
	assertClass(t, "scan after AI", repo.lastClass(t, "1.2.3.4"), aiLegitimate)
}

func TestRecordShieldBlockBeatsAIVerdict(t *testing.T) {
	repo := &fakeAccessRepo{}
	blocked := false
	rec := NewAccessSummaryRecorder(repo, countingLocator{}.locate, 90).
		WithClassifierInputs(nil, func(string) bool { return blocked })

	rec.Record(traffic(recorderDay, "1.2.3.4"))
	rec.RecordAIVerdicts(recorderDay, map[string]domain.Verdict{"1.2.3.4": domain.VerdictLegitimate})
	blocked = true
	rec.Record(traffic(recorderDay, "1.2.3.4"))
	assertClass(t, "blocked after AI", repo.lastClass(t, "1.2.3.4"), rulesHostile)

	rec.RecordAIVerdicts(recorderDay, map[string]domain.Verdict{"1.2.3.4": domain.VerdictLegitimate})
	if len(repo.updates) != 1 {
		t.Errorf("AI verdict on a blocked IP changed the row: %+v", repo.updates)
	}
}

func TestRecordTrustedAlwaysLegitimate(t *testing.T) {
	repo := &fakeAccessRepo{}
	rec := NewAccessSummaryRecorder(repo, countingLocator{}.locate, 90).
		WithClassifierInputs(ipSet("1.2.3.4"), nil)

	rec.Record(scanTraffic(recorderDay, "1.2.3.4"))
	assertClass(t, "scan", repo.lastClass(t, "1.2.3.4"), rulesLegitimate)
	rec.RecordAIVerdicts(recorderDay, map[string]domain.Verdict{"1.2.3.4": domain.VerdictHostile})
	if len(repo.updates) != 0 {
		t.Errorf("AI verdict changed a trusted IP: %+v", repo.updates)
	}
	rec.Record(scanTraffic(recorderDay, "1.2.3.4"))
	assertClass(t, "scan again", repo.lastClass(t, "1.2.3.4"), rulesLegitimate)
}

func TestRecordAIVerdictsSkipsUnknownAndMissingRows(t *testing.T) {
	repo := &fakeAccessRepo{}
	rec := NewAccessSummaryRecorder(repo, countingLocator{}.locate, 90)

	rec.Record(traffic(recorderDay, "1.2.3.4"))
	rec.RecordAIVerdicts(recorderDay, map[string]domain.Verdict{
		"1.2.3.4": domain.VerdictUnknown,
		"9.9.9.9": domain.VerdictHostile,
	})
	if len(repo.updates) != 0 {
		t.Errorf("UpdateClassifications called with %+v, want no call", repo.updates)
	}
}

func TestRecordAfterRestartKeepsStoredAIVerdict(t *testing.T) {
	stored := domain.IPDailyAccess{
		IPDayTraffic:   domain.IPDayTraffic{Day: recorderDay, IP: "1.2.3.4", Requests: 5, Count2xx: 5},
		Classification: aiHostile,
	}
	repo := &fakeAccessRepo{stored: []domain.IPDailyAccess{stored}}
	calls := countingLocator{}
	rec := NewAccessSummaryRecorder(repo, calls.locate, 90)

	rec.Record(traffic(recorderDay, "1.2.3.4"))
	assertClass(t, "after restart", repo.lastClass(t, "1.2.3.4"), aiHostile)
	if calls["1.2.3.4"] != 0 {
		t.Errorf("locator called %d times for a stored IP, want 0", calls["1.2.3.4"])
	}
}

func TestPurgeExpiredUsesRetentionDays(t *testing.T) {
	repo := &fakeAccessRepo{}
	rec := NewAccessSummaryRecorder(repo, countingLocator{}.locate, 90)

	rec.PurgeExpired(time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC))
	want := time.Date(2026, 9, 9, 0, 0, 0, 0, time.UTC)
	if !repo.purgeBefore.Equal(want) {
		t.Errorf("PurgeBefore(%v), want %v", repo.purgeBefore, want)
	}
}

func TestAccessSummaryEndToEnd(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "janus.db")
	logPath := filepath.Join(dir, "access.log")
	// Seeded so the analyzer's cold start skips only this line.
	if err := os.WriteFile(logPath, []byte("\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	repo, err := storage.NewSQLiteRepository(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	rec := NewAccessSummaryRecorder(repo, countingLocator{}.locate, 90).
		WithClassifierInputs(ipSet("4.4.4.4"), nil)
	const interval = 20 * time.Millisecond
	analyzer := logs.NewTrafficAnalyzer(logPath, interval).WithCycleListener(rec.Record)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		analyzer.Run(ctx)
		close(done)
	}()
	// Let the first (cold start) poll pass before writing traffic.
	time.Sleep(5 * interval)

	now := time.Now().UTC()
	type line struct {
		ip     string
		status int
		path   string
	}
	lines := []line{
		{"1.1.1.1", 200, "/"}, {"1.1.1.1", 200, "/"}, {"1.1.1.1", 404, "/.env"},
		{"2.2.2.2", 500, "/"}, {"2.2.2.2", 503, "/"},
		{"3.3.3.3", 301, "/"},
		{"4.4.4.4", 404, "/.git/config"},
	}
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range lines {
		b, _ := json.Marshal(map[string]any{
			"ClientAddr":       l.ip + ":5555",
			"DownstreamStatus": l.status,
			"RouterName":       "web",
			"RequestPath":      l.path,
			"StartUTC":         now.Format(time.RFC3339Nano),
		})
		f.Write(append(b, '\n'))
	}
	f.Close()

	today := domain.DayOf(now)
	var rows []domain.IPDailyAccess
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(interval) {
		rows, err = repo.DailyAccess(today)
		if err == nil && len(rows) == 4 {
			break
		}
	}
	cancel()
	<-done
	assertEndToEndRows(t, rows)

	if err := repo.Close(); err != nil {
		t.Fatal(err)
	}
	repo, err = storage.NewSQLiteRepository(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	rows, err = repo.DailyAccess(today)
	if err != nil {
		t.Fatal(err)
	}
	assertEndToEndRows(t, rows)
}

func assertEndToEndRows(t *testing.T, rows []domain.IPDailyAccess) {
	t.Helper()
	if len(rows) != 4 {
		t.Fatalf("got %d rows, want 4: %+v", len(rows), rows)
	}
	byIP := make(map[string]domain.IPDailyAccess)
	for _, r := range rows {
		byIP[r.IP] = r
	}
	check := func(ip string, req, c2, c4, c5 int, class domain.Classification) {
		r := byIP[ip]
		if r.Requests != req || r.Count2xx != c2 || r.Count4xx != c4 || r.Count5xx != c5 ||
			r.TopRouter != "web" || r.Location.CountryCode != "PT" || r.Classification != class {
			t.Errorf("%s = %+v, want %d/%d/%d/%d %+v", ip, r, req, c2, c4, c5, class)
		}
	}
	check("1.1.1.1", 3, 2, 1, 0, rulesSuspicious)
	check("2.2.2.2", 2, 0, 0, 2, rulesUnknown)
	check("3.3.3.3", 1, 0, 0, 0, rulesUnknown)
	check("4.4.4.4", 1, 0, 1, 0, rulesLegitimate)
	for _, r := range rows {
		if r.Classification.Verdict == "" || r.Classification.Source == "" {
			t.Errorf("%s has an empty classification: %+v", r.IP, r.Classification)
		}
	}
}

func trafficAt(ip string, times ...time.Time) domain.IPDayTraffic {
	t := domain.IPDayTraffic{Day: domain.DayOf(times[0]), IP: ip}
	for _, ts := range times {
		t.Add(200, "web", "/", "", ts)
	}
	return t
}

// hourlyTotals sums every hourly row written, by "dimension/key/hour".
func hourlyTotals(batches [][]domain.HourlyTraffic) map[string]int {
	out := make(map[string]int)
	for _, b := range batches {
		for _, r := range b {
			out[string(r.Dimension)+"/"+r.Key+"/"+r.Hour.Format("15")] += r.Requests
		}
	}
	return out
}

func TestRecordHourlyTraffic(t *testing.T) {
	h10 := recorderDay.Add(10 * time.Hour)
	h11 := recorderDay.Add(11 * time.Hour)
	repo := &fakeAccessRepo{stored: []domain.IPDailyAccess{{
		IPDayTraffic: domain.IPDayTraffic{Day: recorderDay, IP: "5.6.7.8"},
		Location:     domain.IPLocation{CountryCode: "DE", CountryName: "Germany"},
	}}}
	locations := map[string]domain.IPLocation{
		"1.2.3.4": {CountryCode: "RU", CountryName: "Russia", ASN: 12389, ASNOrg: "Rostelecom"},
		"9.9.9.9": {CountryCode: domain.UnknownCountryCode},
	}
	calls := map[string]int{}
	locate := func(ip string) domain.IPLocation {
		calls[ip]++
		return locations[ip]
	}
	rec := NewAccessSummaryRecorder(repo, locate, 90).WithHourlyTraffic(repo)

	rec.Record([]domain.IPDayTraffic{
		trafficAt("1.2.3.4", h10.Add(time.Minute), h10.Add(2*time.Minute), h10.Add(59*time.Minute), h11),
		trafficAt("5.6.7.8", h10.Add(time.Minute), h10.Add(3*time.Minute)),
		trafficAt("9.9.9.9", h10.Add(time.Minute)),
	})
	want := map[string]int{
		"COUNTRY/RU/10": 3, "COUNTRY/RU/11": 1,
		"ASN/12389/10": 3, "ASN/12389/11": 1,
		"COUNTRY/DE/10": 2,
	}
	got := hourlyTotals(repo.hourly)
	if len(repo.hourly) != 1 || len(got) != len(want) {
		t.Fatalf("hourly writes = %v, totals = %v; want 1 write with %v", repo.hourly, got, want)
	}
	for k, n := range want {
		if got[k] != n {
			t.Errorf("%s = %d, want %d", k, got[k], n)
		}
	}

	t.Run("known IP keeps the stored location", func(t *testing.T) {
		rec.Record([]domain.IPDayTraffic{trafficAt("1.2.3.4", h11.Add(time.Minute))})
		if calls["1.2.3.4"] != 1 {
			t.Errorf("locator called %d times, want 1", calls["1.2.3.4"])
		}
		if got := hourlyTotals(repo.hourly[1:]); got["COUNTRY/RU/11"] != 1 || got["ASN/12389/11"] != 1 {
			t.Errorf("second cycle totals = %v, want RU and AS12389 at 11h", got)
		}
	})
}

func TestRecordHourlyTrafficSkippedWhenDailyWriteFails(t *testing.T) {
	repo := &fakeAccessRepo{failNext: true}
	rec := NewAccessSummaryRecorder(repo, countingLocator{}.locate, 90).WithHourlyTraffic(repo)
	rec.Record(traffic(recorderDay, "1.2.3.4"))
	if len(repo.hourly) != 0 {
		t.Errorf("AddHourlyTraffic called %d times after a failed daily write, want 0", len(repo.hourly))
	}
}

func TestRecordWithoutHourlyTraffic(t *testing.T) {
	repo := &fakeAccessRepo{}
	rec := NewAccessSummaryRecorder(repo, countingLocator{}.locate, 90)
	rec.Record([]domain.IPDayTraffic{trafficAt("1.2.3.4", recorderDay.Add(10*time.Hour))})
	rec.PurgeExpired(recorderDay.Add(10 * time.Hour))
	if len(repo.hourly) != 0 || !repo.hourlyPurgeBefore.IsZero() {
		t.Errorf("hourly writes = %v, purge = %v; want none", repo.hourly, repo.hourlyPurgeBefore)
	}
}

func TestPurgeExpiredPurgesHourlyTraffic(t *testing.T) {
	repo := &fakeAccessRepo{}
	rec := NewAccessSummaryRecorder(repo, countingLocator{}.locate, 90).WithHourlyTraffic(repo)
	rec.PurgeExpired(time.Date(2026, 12, 8, 10, 30, 0, 0, time.UTC))
	if want := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC); !repo.hourlyPurgeBefore.Equal(want) {
		t.Errorf("hourly purge before %v, want %v", repo.hourlyPurgeBefore, want)
	}
}
