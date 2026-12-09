package app

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/janus-project/janus/domain"
	"github.com/janus-project/janus/internal/infrastructure/geoip"
)

// accessPurgeInterval is how often expired daily access rows are deleted.
const accessPurgeInterval = time.Hour

// IPLocator resolves the geographic and network origin of an IP.
type IPLocator func(ip string) domain.IPLocation

// NewGeoLocator combines the city and ASN GeoIP lookups into one IPLocator.
func NewGeoLocator(geo *geoip.Reader, asn *geoip.ASNReader) IPLocator {
	return func(ip string) domain.IPLocation {
		meta := geo.Lookup(ip)
		as := asn.Lookup(ip)
		return domain.IPLocation{
			CountryCode: meta.CountryCode,
			CountryName: meta.CountryName,
			City:        meta.City,
			Latitude:    meta.Latitude,
			Longitude:   meta.Longitude,
			ASN:         as.ASN,
			ASNOrg:      as.Organization,
		}
	}
}

// AccessSummaryRecorder stores the analyzer's per-cycle totals as daily
// per-IP rows, classifies each IP and deletes rows older than the retention period.
type AccessSummaryRecorder struct {
	repo          domain.IPDailyAccessRepository
	locate        IPLocator
	retentionDays int
	isTrusted     func(ip string) bool
	isBlocked     func(ip string) bool
	hourly        domain.HourlyTrafficRepository // nil = no per-hour totals

	mu   sync.Mutex
	days map[time.Time]map[string]ipDayState // day → IP → state; a day present here is loaded
}

// ipDayState is what the recorder knows about one stored (day, IP) row.
type ipDayState struct {
	class            domain.Classification
	requests, errors int
	loc              domain.IPLocation
}

func never(string) bool { return false }

// NewAccessSummaryRecorder returns a recorder that keeps retentionDays days of rows.
func NewAccessSummaryRecorder(repo domain.IPDailyAccessRepository, locate IPLocator, retentionDays int) *AccessSummaryRecorder {
	return &AccessSummaryRecorder{
		repo:          repo,
		locate:        locate,
		retentionDays: retentionDays,
		isTrusted:     never,
		isBlocked:     never,
		days:          make(map[time.Time]map[string]ipDayState),
	}
}

// WithClassifierInputs sets how the recorder knows trusted and Shield-blocked IPs. nil means never.
func (s *AccessSummaryRecorder) WithClassifierInputs(isTrusted, isBlocked func(ip string) bool) *AccessSummaryRecorder {
	s.isTrusted, s.isBlocked = orNever(isTrusted), orNever(isBlocked)
	return s
}

// WithHourlyTraffic also stores per-hour country/operator totals for spike alerts.
func (s *AccessSummaryRecorder) WithHourlyTraffic(repo domain.HourlyTrafficRepository) *AccessSummaryRecorder {
	s.hourly = repo
	return s
}

func orNever(fn func(ip string) bool) func(ip string) bool {
	if fn == nil {
		return never
	}
	return fn
}

// Record stores one analyzer cycle. The IP is located only the first time it
// appears on a day; later rows keep the stored location.
func (s *AccessSummaryRecorder) Record(batch []domain.IPDayTraffic) {
	if len(batch) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	latest := batch[0].Day
	for _, t := range batch {
		// Writing without the day's state could overwrite a stored AI verdict.
		if err := s.loadDay(t.Day); err != nil {
			slog.Warn("daily IP access summary: read failed, cycle dropped", "day", t.Day, "err", err)
			return
		}
		if t.Day.After(latest) {
			latest = t.Day
		}
	}

	records := make([]domain.IPDailyAccess, len(batch))
	states := make([]ipDayState, len(batch))
	for i, t := range batch {
		prev, known := s.days[t.Day][t.IP]
		next := ipDayState{
			requests: prev.requests + t.Requests,
			errors:   prev.errors + t.Count4xx + t.Count5xx,
			loc:      prev.loc,
		}
		next.class = domain.ResolveByRules(prev.class, domain.RuleSignals{
			Trusted:   s.isTrusted(t.IP),
			Blocked:   s.isBlocked(t.IP),
			ScanProbe: t.ScanProbe,
			Requests:  next.requests,
			Errors:    next.errors,
		})
		records[i] = domain.IPDailyAccess{IPDayTraffic: t, Classification: next.class}
		if !known {
			next.loc = s.locate(t.IP)
			records[i].Location = next.loc
		}
		states[i] = next
	}

	if err := s.repo.UpsertDaily(records); err != nil {
		slog.Warn("daily IP access summary: write failed, cycle dropped", "ips", len(records), "err", err)
		return
	}
	// Stored only after a successful write so a failed cycle is located and counted again.
	for i, t := range batch {
		s.days[t.Day][t.IP] = states[i]
	}
	s.forgetDaysBefore(latest.AddDate(0, 0, -1))
	s.recordHourly(batch, states)
}

// recordHourly stores the per-hour country/operator totals of a cycle whose daily rows were written.
// On failure only these hours are lost; the daily summary is already stored.
func (s *AccessSummaryRecorder) recordHourly(batch []domain.IPDayTraffic, states []ipDayState) {
	if s.hourly == nil {
		return
	}
	var rows []domain.HourlyTraffic
	for i, t := range batch {
		rows = append(rows, domain.HourlyTrafficOf(states[i].loc, t.RequestsByHour)...)
	}
	if err := s.hourly.AddHourlyTraffic(rows); err != nil {
		slog.Warn("hourly traffic: write failed, cycle hours dropped", "rows", len(rows), "err", err)
	}
}

// RecordAIVerdicts stores the AI verdicts of one analysis on the day of at. IPs without a row that day are skipped.
func (s *AccessSummaryRecorder) RecordAIVerdicts(at time.Time, verdicts map[string]domain.Verdict) {
	s.mu.Lock()
	defer s.mu.Unlock()

	day := domain.DayOf(at)
	if err := s.loadDay(day); err != nil {
		slog.Warn("daily IP access summary: read failed, AI verdicts dropped", "day", day, "err", err)
		return
	}
	ips := s.days[day]
	changes := make(map[string]domain.Classification)
	for ip, v := range verdicts {
		cur, ok := ips[ip]
		if !ok {
			continue
		}
		if next := domain.ApplyAIVerdict(cur.class, v, s.isTrusted(ip), s.isBlocked(ip)); next != cur.class {
			changes[ip] = next
		}
	}
	if len(changes) == 0 {
		return
	}
	if err := s.repo.UpdateClassifications(day, changes); err != nil {
		slog.Warn("daily IP access summary: AI verdicts write failed", "ips", len(changes), "err", err)
		return
	}
	for ip, c := range changes {
		st := ips[ip]
		st.class = c
		ips[ip] = st
	}
}

// loadDay reads the stored rows of day once, so a restart neither loses an AI
// verdict nor locates the IP again. Callers hold s.mu.
func (s *AccessSummaryRecorder) loadDay(day time.Time) error {
	if _, ok := s.days[day]; ok {
		return nil
	}
	rows, err := s.repo.DailyAccess(day)
	if err != nil {
		return err
	}
	ips := make(map[string]ipDayState, len(rows))
	for _, r := range rows {
		ips[r.IP] = ipDayState{
			class:    r.Classification,
			requests: r.Requests,
			errors:   r.Count4xx + r.Count5xx,
			loc:      r.Location,
		}
	}
	s.days[day] = ips
	return nil
}

func (s *AccessSummaryRecorder) forgetDaysBefore(day time.Time) {
	for d := range s.days {
		if d.Before(day) {
			delete(s.days, d)
		}
	}
}

// PurgeExpired deletes the days older than the retention period counted from now,
// and the hourly totals older than domain.SpikeRetentionDays.
func (s *AccessSummaryRecorder) PurgeExpired(now time.Time) {
	s.purgeDaily(now)
	s.purgeHourly(now)
}

func (s *AccessSummaryRecorder) purgeDaily(now time.Time) {
	cutoff := domain.DayOf(now).AddDate(0, 0, -s.retentionDays)
	n, err := s.repo.PurgeBefore(cutoff)
	if err != nil {
		slog.Warn("daily IP access summary: purge failed", "before", cutoff, "err", err)
		return
	}
	if n > 0 {
		slog.Info("daily IP access summary: purged expired rows", "rows", n, "before", cutoff)
	}
}

func (s *AccessSummaryRecorder) purgeHourly(now time.Time) {
	if s.hourly == nil {
		return
	}
	cutoff := domain.HourOf(now).AddDate(0, 0, -domain.SpikeRetentionDays)
	n, err := s.hourly.PurgeHourlyTrafficBefore(cutoff)
	if err != nil {
		slog.Warn("hourly traffic: purge failed", "before", cutoff, "err", err)
		return
	}
	if n > 0 {
		slog.Info("hourly traffic: purged expired rows", "rows", n, "before", cutoff)
	}
}

// Run purges expired rows at start and every accessPurgeInterval. Blocks until ctx is cancelled.
func (s *AccessSummaryRecorder) Run(ctx context.Context) {
	s.PurgeExpired(time.Now())
	tk := time.NewTicker(accessPurgeInterval)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tk.C:
			s.PurgeExpired(now)
		}
	}
}
