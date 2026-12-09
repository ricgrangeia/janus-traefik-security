package app

import (
	"context"
	"log/slog"
	"time"

	"github.com/janus-project/janus/domain"
)

const (
	dailyDigestCheckInterval = time.Minute
	// dailyDigestRetryDelay spaces attempts after a failure so a Telegram outage does not log every minute.
	dailyDigestRetryDelay = 10 * time.Minute
)

// DigestSender sends a daily digest; *telegram.Notifier implements it.
type DigestSender interface {
	SendDailyDigest(d domain.DailyDigest) error
}

// DailyDigestService sends yesterday's digest once a day after the scheduled time.
type DailyDigestService struct {
	reader   domain.DailyDigestReader
	log      domain.DailyDigestLog
	sender   DigestSender
	schedule domain.DailyDigestSchedule
	now      func() time.Time
	retryAt  time.Time // after a failure, no new attempt before this
}

// NewDailyDigestService creates the service; Run starts it.
func NewDailyDigestService(reader domain.DailyDigestReader, log domain.DailyDigestLog, sender DigestSender, schedule domain.DailyDigestSchedule) *DailyDigestService {
	return &DailyDigestService{reader: reader, log: log, sender: sender, schedule: schedule, now: time.Now}
}

// Tick sends the digest if it is due. Run calls it at start and every minute.
func (s *DailyDigestService) Tick() {
	now := s.now()
	if now.Before(s.retryAt) {
		return
	}
	last, sent, err := s.log.LastDigestDay()
	if err != nil {
		s.fail(now, "read last daily digest day", err)
		return
	}
	day, due := s.schedule.DueDay(now, last, sent)
	if !due {
		return
	}
	d, err := s.reader.DailyDigest(day, domain.DailyDigestTopN, domain.DailyDigestMaxBlockedIPs)
	if err != nil {
		s.fail(now, "read daily digest", err)
		return
	}
	if err := s.sender.SendDailyDigest(d); err != nil {
		s.fail(now, "send daily digest", err)
		return
	}
	if err := s.log.MarkDigestSent(day, now); err != nil {
		// The digest went out; waiting avoids resending it next minute, but a restart may resend it.
		s.fail(now, "record daily digest as sent (it may be sent again after a restart)", err)
		return
	}
	slog.Info("daily digest sent", "day", day.Format(domain.DayLayout))
}

func (s *DailyDigestService) fail(now time.Time, what string, err error) {
	slog.Warn("daily digest: "+what+" failed", "error", err, "retry_in", dailyDigestRetryDelay)
	s.retryAt = now.Add(dailyDigestRetryDelay)
}

// Run blocks until ctx is cancelled.
func (s *DailyDigestService) Run(ctx context.Context) {
	s.Tick()
	tk := time.NewTicker(dailyDigestCheckInterval)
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
