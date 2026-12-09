package app

import (
	"errors"
	"testing"
	"time"

	"github.com/janus-project/janus/domain"
)

var errDigestFake = errors.New("fake failure")

type fakeDigestReader struct {
	days             []time.Time
	topN, maxBlocked int
	err              error
}

func (f *fakeDigestReader) DailyDigest(day time.Time, topN, maxBlocked int) (domain.DailyDigest, error) {
	f.days = append(f.days, day)
	f.topN, f.maxBlocked = topN, maxBlocked
	return domain.DailyDigest{Day: day}, f.err
}

type fakeDigestLog struct {
	last             time.Time
	sent             bool
	marks            int
	lastErr, markErr error
}

func (f *fakeDigestLog) LastDigestDay() (time.Time, bool, error) { return f.last, f.sent, f.lastErr }

func (f *fakeDigestLog) MarkDigestSent(day, _ time.Time) error {
	f.marks++
	if f.markErr != nil {
		return f.markErr
	}
	if !f.sent || day.After(f.last) {
		f.last, f.sent = day, true
	}
	return nil
}

type fakeDigestSender struct {
	sent []domain.DailyDigest
	err  error
}

func (f *fakeDigestSender) SendDailyDigest(d domain.DailyDigest) error {
	if f.err != nil {
		return f.err
	}
	f.sent = append(f.sent, d)
	return nil
}

func digestAt(d, h, m int) time.Time { return time.Date(2026, 12, d, h, m, 0, 0, time.UTC) }

func digestDay(d int) time.Time { return time.Date(2026, 12, d, 0, 0, 0, 0, time.UTC) }

func newTestDigestService(t *testing.T, reader *fakeDigestReader, log *fakeDigestLog, sender *fakeDigestSender) (*DailyDigestService, *time.Time) {
	t.Helper()
	schedule, ok := domain.ParseDailyDigestSchedule("06:30")
	if !ok {
		t.Fatal("parse 06:30")
	}
	s := NewDailyDigestService(reader, log, sender, schedule)
	now := new(time.Time)
	s.now = func() time.Time { return *now }
	return s, now
}

func tickAt(s *DailyDigestService, now *time.Time, at time.Time) {
	*now = at
	s.Tick()
}

func assertSentDays(t *testing.T, sender *fakeDigestSender, want ...time.Time) {
	t.Helper()
	if len(sender.sent) != len(want) {
		t.Fatalf("sent %d digests, want %d", len(sender.sent), len(want))
	}
	for i, w := range want {
		if !sender.sent[i].Day.Equal(w) {
			t.Errorf("digest %d day = %v, want %v", i, sender.sent[i].Day, w)
		}
	}
}

func TestDailyDigestSendsOnceAfterTheTime(t *testing.T) {
	reader, log, sender := &fakeDigestReader{}, &fakeDigestLog{}, &fakeDigestSender{}
	s, now := newTestDigestService(t, reader, log, sender)

	tickAt(s, now, digestAt(8, 6, 0))
	assertSentDays(t, sender)

	tickAt(s, now, digestAt(8, 6, 30))
	assertSentDays(t, sender, digestDay(7))
	if reader.topN != domain.DailyDigestTopN || reader.maxBlocked != domain.DailyDigestMaxBlockedIPs {
		t.Errorf("limits = %d/%d, want %d/%d", reader.topN, reader.maxBlocked, domain.DailyDigestTopN, domain.DailyDigestMaxBlockedIPs)
	}
	if !log.sent || !log.last.Equal(digestDay(7)) {
		t.Errorf("log = %v (sent %v), want %v", log.last, log.sent, digestDay(7))
	}

	tickAt(s, now, digestAt(8, 6, 31))
	tickAt(s, now, digestAt(8, 23, 59))
	assertSentDays(t, sender, digestDay(7))

	// Restart: a new service with the same log.
	s2, now2 := newTestDigestService(t, reader, log, sender)
	tickAt(s2, now2, digestAt(8, 12, 0))
	assertSentDays(t, sender, digestDay(7))
	tickAt(s2, now2, digestAt(9, 6, 30))
	assertSentDays(t, sender, digestDay(7), digestDay(8))
}

func TestDailyDigestLateStartSendsYesterdayOnly(t *testing.T) {
	log := &fakeDigestLog{last: digestDay(6), sent: true}
	sender := &fakeDigestSender{}
	s, now := newTestDigestService(t, &fakeDigestReader{}, log, sender)

	tickAt(s, now, digestAt(8, 20, 0))
	tickAt(s, now, digestAt(8, 20, 1))
	assertSentDays(t, sender, digestDay(7))
}

func TestDailyDigestSendFailureRetriesLater(t *testing.T) {
	log := &fakeDigestLog{}
	sender := &fakeDigestSender{err: errDigestFake}
	reader := &fakeDigestReader{}
	s, now := newTestDigestService(t, reader, log, sender)

	tickAt(s, now, digestAt(8, 6, 30))
	if log.marks != 0 {
		t.Fatalf("marked %d days after a failed send, want 0", log.marks)
	}
	sender.err = nil
	tickAt(s, now, digestAt(8, 6, 35))
	assertSentDays(t, sender)
	if len(reader.days) != 1 {
		t.Errorf("read %d times before the retry delay, want 1", len(reader.days))
	}
	tickAt(s, now, digestAt(8, 6, 40))
	assertSentDays(t, sender, digestDay(7))
	if !log.sent || !log.last.Equal(digestDay(7)) {
		t.Errorf("log = %v (sent %v), want %v", log.last, log.sent, digestDay(7))
	}
}

func TestDailyDigestReadFailuresWait(t *testing.T) {
	cases := map[string]struct {
		reader *fakeDigestReader
		log    *fakeDigestLog
	}{
		"reader":        {&fakeDigestReader{err: errDigestFake}, &fakeDigestLog{}},
		"LastDigestDay": {&fakeDigestReader{}, &fakeDigestLog{lastErr: errDigestFake}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			sender := &fakeDigestSender{}
			s, now := newTestDigestService(t, c.reader, c.log, sender)
			tickAt(s, now, digestAt(8, 6, 30))
			assertSentDays(t, sender)

			c.reader.err, c.log.lastErr = nil, nil
			tickAt(s, now, digestAt(8, 6, 39))
			assertSentDays(t, sender)
			tickAt(s, now, digestAt(8, 6, 40))
			assertSentDays(t, sender, digestDay(7))
		})
	}
}

func TestDailyDigestMarkFailureDoesNotResendAtOnce(t *testing.T) {
	log := &fakeDigestLog{markErr: errDigestFake}
	sender := &fakeDigestSender{}
	s, now := newTestDigestService(t, &fakeDigestReader{}, log, sender)

	tickAt(s, now, digestAt(8, 6, 30))
	tickAt(s, now, digestAt(8, 6, 31))
	assertSentDays(t, sender, digestDay(7))
}
