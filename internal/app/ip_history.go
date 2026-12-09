package app

import (
	"log/slog"
	"time"

	"github.com/janus-project/janus/domain"
)

// IPSheet is everything the dashboard shows about one IP.
type IPSheet struct {
	domain.IPHistory
	From, To     time.Time
	ShieldEvents []domain.ShieldEvent
	Blocked      bool // now, in the Shield
	Trusted      bool // now, in the trusted whitelist
}

// IPHistoryService builds the sheet of one IP from the daily summary and the Shield events.
type IPHistoryService struct {
	history   domain.IPHistoryReader
	events    domain.ShieldEventRepository
	isBlocked func(ip string) bool
	isTrusted func(ip string) bool
	now       func() time.Time
}

// NewIPHistoryService returns a service reading from history and events. nil isBlocked/isTrusted mean never.
func NewIPHistoryService(history domain.IPHistoryReader, events domain.ShieldEventRepository, isBlocked, isTrusted func(string) bool) *IPHistoryService {
	return &IPHistoryService{
		history:   history,
		events:    events,
		isBlocked: orNever(isBlocked),
		isTrusted: orNever(isTrusted),
		now:       time.Now,
	}
}

// Sheet returns the history of ip in the period ending today (UTC); ErrIPHistoryNotFound if it has no days.
func (s *IPHistoryService) Sheet(ip string, period domain.AccessPeriod) (IPSheet, error) {
	now := s.now()
	from, to := period.FirstDay(now), domain.DayOf(now)
	h, err := s.history.IPHistory(ip, from, to, domain.IPHistoryTopKeys)
	if err != nil {
		return IPSheet{}, err
	}
	if len(h.Days) == 0 {
		return IPSheet{}, domain.ErrIPHistoryNotFound
	}
	events, err := s.events.ShieldEvents(ip, from, domain.IPHistoryMaxShieldEvents)
	if err != nil {
		return IPSheet{}, err
	}
	if h.TopPaths == nil {
		h.TopPaths = []domain.KeyCount{}
	}
	if h.TopUserAgents == nil {
		h.TopUserAgents = []domain.KeyCount{}
	}
	if events == nil {
		events = []domain.ShieldEvent{}
	}
	return IPSheet{
		IPHistory:    h,
		From:         from,
		To:           to,
		ShieldEvents: events,
		Blocked:      s.isBlocked(ip),
		Trusted:      s.isTrusted(ip),
	}, nil
}

// NewShieldEventRecorder returns a Shield event listener that stores every event; a failed write is only logged.
func NewShieldEventRecorder(repo domain.ShieldEventRepository) func(domain.ShieldEvent) {
	return func(e domain.ShieldEvent) {
		if err := repo.AddShieldEvent(e); err != nil {
			slog.Warn("shield event not stored", "ip", e.IP, "action", e.Action, "err", err)
		}
	}
}
