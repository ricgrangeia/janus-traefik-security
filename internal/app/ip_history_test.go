package app

import (
	"errors"
	"testing"
	"time"

	"github.com/janus-project/janus/domain"
)

type fakeIPHistoryReader struct {
	ip       string
	from, to time.Time
	topN     int
	result   domain.IPHistory
	err      error
}

func (f *fakeIPHistoryReader) IPHistory(ip string, from, to time.Time, topN int) (domain.IPHistory, error) {
	f.ip, f.from, f.to, f.topN = ip, from, to, topN
	return f.result, f.err
}

type fakeShieldEvents struct {
	called bool
	from   time.Time
	limit  int
	result []domain.ShieldEvent
	err    error
	added  []domain.ShieldEvent
}

func (f *fakeShieldEvents) AddShieldEvent(e domain.ShieldEvent) error {
	if f.err != nil {
		return f.err
	}
	f.added = append(f.added, e)
	return nil
}

func (f *fakeShieldEvents) ShieldEvents(_ string, from time.Time, limit int) ([]domain.ShieldEvent, error) {
	f.called, f.from, f.limit = true, from, limit
	return f.result, f.err
}

var sheetNow = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

func newTestIPHistory(h domain.IPHistoryReader, e domain.ShieldEventRepository, blocked, trusted bool) *IPHistoryService {
	s := NewIPHistoryService(h, e,
		func(string) bool { return blocked },
		func(string) bool { return trusted })
	s.now = func() time.Time { return sheetNow }
	return s
}

func oneDay() domain.IPHistory {
	return domain.IPHistory{IP: "1.2.3.4", Days: []domain.IPDayHistory{{Day: domain.DayOf(sheetNow), Requests: 3}}}
}

func TestSheetPeriodAndStatus(t *testing.T) {
	reader := &fakeIPHistoryReader{result: oneDay()}
	events := &fakeShieldEvents{result: []domain.ShieldEvent{{IP: "1.2.3.4", Action: domain.ShieldActionBlock}}}
	sheet, err := newTestIPHistory(reader, events, true, true).Sheet("1.2.3.4", domain.AccessPeriodQuarter)
	if err != nil {
		t.Fatalf("Sheet: %v", err)
	}
	wantFrom := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC) // D-89
	wantTo := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	if reader.ip != "1.2.3.4" || !reader.from.Equal(wantFrom) || !reader.to.Equal(wantTo) || reader.topN != domain.IPHistoryTopKeys {
		t.Errorf("reader got %s %v..%v top %d, want 1.2.3.4 %v..%v top %d",
			reader.ip, reader.from, reader.to, reader.topN, wantFrom, wantTo, domain.IPHistoryTopKeys)
	}
	if !events.from.Equal(wantFrom) || events.limit != domain.IPHistoryMaxShieldEvents {
		t.Errorf("events got from %v limit %d", events.from, events.limit)
	}
	if !sheet.From.Equal(wantFrom) || !sheet.To.Equal(wantTo) || len(sheet.Days) != 1 || len(sheet.ShieldEvents) != 1 {
		t.Errorf("sheet = %+v", sheet)
	}
	if !sheet.Blocked || !sheet.Trusted {
		t.Errorf("Blocked/Trusted = %v/%v, want true/true", sheet.Blocked, sheet.Trusted)
	}

	sheet, _ = newTestIPHistory(&fakeIPHistoryReader{result: oneDay()}, &fakeShieldEvents{}, false, false).Sheet("1.2.3.4", domain.AccessPeriodQuarter)
	if sheet.Blocked || sheet.Trusted {
		t.Errorf("Blocked/Trusted = %v/%v, want false/false", sheet.Blocked, sheet.Trusted)
	}
}

func TestSheetWithoutDaysIsNotFound(t *testing.T) {
	events := &fakeShieldEvents{}
	_, err := newTestIPHistory(&fakeIPHistoryReader{}, events, false, false).Sheet("1.2.3.4", domain.AccessPeriodQuarter)
	if !errors.Is(err, domain.ErrIPHistoryNotFound) {
		t.Errorf("err = %v, want ErrIPHistoryNotFound", err)
	}
	if events.called {
		t.Error("Shield events read for an IP without days")
	}
}

func TestSheetReturnsReaderErrors(t *testing.T) {
	boom := errors.New("boom")
	if _, err := newTestIPHistory(&fakeIPHistoryReader{err: boom}, &fakeShieldEvents{}, false, false).
		Sheet("1.2.3.4", domain.AccessPeriodQuarter); !errors.Is(err, boom) {
		t.Errorf("history error = %v, want %v", err, boom)
	}
	if _, err := newTestIPHistory(&fakeIPHistoryReader{result: oneDay()}, &fakeShieldEvents{err: boom}, false, false).
		Sheet("1.2.3.4", domain.AccessPeriodQuarter); !errors.Is(err, boom) {
		t.Errorf("events error = %v, want %v", err, boom)
	}
}

func TestSheetNilSlicesBecomeEmpty(t *testing.T) {
	sheet, err := newTestIPHistory(&fakeIPHistoryReader{result: oneDay()}, &fakeShieldEvents{}, false, false).
		Sheet("1.2.3.4", domain.AccessPeriodQuarter)
	if err != nil {
		t.Fatalf("Sheet: %v", err)
	}
	if sheet.TopPaths == nil || sheet.TopUserAgents == nil || sheet.ShieldEvents == nil {
		t.Errorf("nil slices: %+v", sheet)
	}
}

func TestShieldEventRecorder(t *testing.T) {
	e := domain.ShieldEvent{IP: "1.2.3.4", Action: domain.ShieldActionBlock, Origin: domain.ShieldOriginManual, At: sheetNow}

	NewShieldEventRecorder(&fakeShieldEvents{err: errors.New("disk full")})(e)

	repo := &fakeShieldEvents{}
	NewShieldEventRecorder(repo)(e)
	if len(repo.added) != 1 || repo.added[0] != e {
		t.Errorf("stored = %+v, want [%+v]", repo.added, e)
	}
}
