package app

import (
	"context"
	"log/slog"
	"time"

	"github.com/janus-project/janus/domain"
)

const spikeCheckInterval = time.Minute

// SpikeSender sends a spike alert; *telegram.Notifier implements it.
type SpikeSender interface {
	SendSpikeAlert(a domain.SpikeAlert) error
}

// SpikeAlertService raises an alert when a country or operator has far more traffic than usual this hour.
type SpikeAlertService struct {
	traffic    domain.HourlyTrafficReader
	alerts     domain.SpikeAlertRepository
	sender     SpikeSender // nil = dashboard only
	rule       domain.SpikeRule
	now        func() time.Time
	purgedHour time.Time // last hour old alerts were purged
}

// spikeAlertKey identifies what one alert is about, for the cooldown.
type spikeAlertKey struct {
	dimension domain.TrafficDimension
	key       string
}

// NewSpikeAlertService creates the service; Run starts it.
func NewSpikeAlertService(traffic domain.HourlyTrafficReader, alerts domain.SpikeAlertRepository, rule domain.SpikeRule) *SpikeAlertService {
	return &SpikeAlertService{traffic: traffic, alerts: alerts, rule: rule, now: time.Now}
}

// WithSender also sends each new alert through sender.
func (s *SpikeAlertService) WithSender(sender SpikeSender) *SpikeAlertService {
	s.sender = sender
	return s
}

// Tick compares the current hour with the previous days and raises the new spikes.
func (s *SpikeAlertService) Tick() {
	now := s.now()
	hour := domain.HourOf(now)
	s.purgeOncePerHour(now, hour)

	comparisons, err := s.traffic.HourlyComparison(hour, domain.SpikeBaselineDays)
	if err != nil {
		slog.Warn("traffic spike: read hourly traffic failed", "err", err)
		return
	}
	recent, err := s.alerts.SpikeAlertsSince(now.Add(-domain.SpikeAlertCooldown))
	if err != nil {
		// Without knowing what was already sent, a new alert could repeat one.
		slog.Warn("traffic spike: read recent alerts failed", "err", err)
		return
	}
	alerted := make(map[spikeAlertKey]bool, len(recent))
	for _, a := range recent {
		// The read includes an alert exactly SpikeAlertCooldown old; ActiveAt decides.
		if a.ActiveAt(now) {
			alerted[spikeAlertKey{a.Dimension, a.Key}] = true
		}
	}

	for _, c := range comparisons {
		baseline := c.BaselineAverage()
		k := spikeAlertKey{c.Dimension, c.Key}
		if alerted[k] || !s.rule.IsSpike(c.Requests, baseline) {
			continue
		}
		a := domain.SpikeAlert{
			Dimension: c.Dimension, Key: c.Key, Label: c.Label,
			Hour: hour, Requests: c.Requests, Baseline: baseline, At: now,
		}
		s.raise(a)
		alerted[k] = true
	}
}

// raise stores the alert and then sends it. An alert that cannot be stored is not
// sent, or it would be sent again every minute.
func (s *SpikeAlertService) raise(a domain.SpikeAlert) {
	if err := s.alerts.AddSpikeAlert(a); err != nil {
		slog.Warn("traffic spike: store alert failed, not sent", "dimension", a.Dimension, "key", a.Key, "err", err)
		return
	}
	slog.Info("traffic spike", "dimension", a.Dimension, "key", a.Key, "requests", a.Requests, "baseline", a.Baseline)
	if s.sender == nil {
		return
	}
	if err := s.sender.SendSpikeAlert(a); err != nil {
		slog.Warn("traffic spike: send alert failed", "dimension", a.Dimension, "key", a.Key, "err", err)
	}
}

// purgeOncePerHour deletes the old alerts on the first tick of each hour.
func (s *SpikeAlertService) purgeOncePerHour(now, hour time.Time) {
	if hour.Equal(s.purgedHour) {
		return
	}
	s.purgedHour = hour
	if _, err := s.alerts.PurgeSpikeAlertsBefore(now.AddDate(0, 0, -domain.SpikeRetentionDays)); err != nil {
		slog.Warn("traffic spike: purge old alerts failed", "err", err)
	}
}

// Run ticks at start and every spikeCheckInterval. Blocks until ctx is cancelled.
func (s *SpikeAlertService) Run(ctx context.Context) {
	s.Tick()
	tk := time.NewTicker(spikeCheckInterval)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			s.Tick()
		}
	}
}

// Recent returns the alerts of the last domain.SpikeAlertRecentWindow, newest first.
func (s *SpikeAlertService) Recent() ([]domain.SpikeAlertStatus, error) {
	now := s.now()
	alerts, err := s.alerts.SpikeAlertsSince(now.Add(-domain.SpikeAlertRecentWindow))
	if err != nil {
		return nil, err
	}
	alerts = alerts[:min(len(alerts), domain.SpikeAlertListMax)]
	out := make([]domain.SpikeAlertStatus, len(alerts))
	for i, a := range alerts {
		out[i] = domain.SpikeAlertStatus{SpikeAlert: a, Active: a.ActiveAt(now)}
	}
	return out, nil
}
