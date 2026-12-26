package pulse

import (
	"context"
	"sync"
	"time"

	"github.com/janus-project/janus/domain"
)

const (
	window         = 5 * time.Minute  // period the error rate refers to
	sampleInterval = time.Minute      // how often Run reads the metrics
	minSampleGap   = 30 * time.Second // closer readings are compared but not kept
	minRequests    = 20               // fewer requests in the window say nothing about the rate
)

// Monitor turns Traefik's counters, which only grow, into the error rate of the last few
// minutes by comparing each reading with an earlier one. Safe for concurrent use.
type Monitor struct {
	threshold float64

	mu      sync.Mutex
	samples []sample // oldest first
}

type sample struct {
	at       time.Time
	services map[string]counters
}

// NewMonitor returns a monitor that alerts at the given error rate (0 = default).
func NewMonitor(threshold float64) *Monitor {
	if threshold <= 0 {
		threshold = defaultAlertThreshold
	}
	return &Monitor{threshold: threshold}
}

// Run reads the metrics every minute until ctx is cancelled, so there is always a recent
// reading to compare with. A failed read is skipped: metrics may be disabled in Traefik.
func (m *Monitor) Run(ctx context.Context, fetch func() (string, error)) {
	tk := time.NewTicker(sampleInterval)
	defer tk.Stop()
	for {
		if text, err := fetch(); err == nil {
			m.Observe(text)
		}
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
		}
	}
}

// Observe records a reading of Traefik's /metrics and returns the services whose error
// rate since the start of the window reaches the threshold. The first reading has nothing
// to compare with and returns no alerts.
func (m *Monitor) Observe(metricsText string) []domain.PulseAlert {
	return m.observeAt(metricsText, time.Now())
}

func (m *Monitor) observeAt(metricsText string, now time.Time) []domain.PulseAlert {
	current := sample{at: now, services: parseServices(metricsText)}

	m.mu.Lock()
	defer m.mu.Unlock()

	// The newest reading at least one window old is the baseline; older ones are useless.
	for len(m.samples) > 1 && now.Sub(m.samples[1].at) >= window {
		m.samples = m.samples[1:]
	}
	if len(m.samples) == 0 {
		m.samples = append(m.samples, current)
		return nil
	}
	baseline := m.samples[0]
	if now.Sub(m.samples[len(m.samples)-1].at) >= minSampleGap {
		m.samples = append(m.samples, current)
	}
	return alertsBetween(baseline.services, current.services, m.threshold)
}

func alertsBetween(before, after map[string]counters, threshold float64) []domain.PulseAlert {
	var alerts []domain.PulseAlert
	for svc, c := range after {
		d := c.since(before[svc])
		if d.total < minRequests {
			continue
		}
		rate := (d.c4xx + d.c5xx) / d.total
		if rate >= threshold {
			alerts = append(alerts, domain.PulseAlert{
				ServiceName: svc,
				Total:       d.total,
				Count4xx:    d.c4xx,
				Count5xx:    d.c5xx,
				ErrorRate:   rate,
			})
		}
	}
	return alerts
}

// counters are the requests of one service since Traefik started.
type counters struct{ total, c4xx, c5xx float64 }

// since returns what was added after earlier. A counter that went down means Traefik
// restarted, so everything it holds now is new.
func (c counters) since(earlier counters) counters {
	if c.total < earlier.total || c.c4xx < earlier.c4xx || c.c5xx < earlier.c5xx {
		return c
	}
	return counters{c.total - earlier.total, c.c4xx - earlier.c4xx, c.c5xx - earlier.c5xx}
}
