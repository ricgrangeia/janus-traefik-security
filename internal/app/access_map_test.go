package app

import (
	"errors"
	"testing"
	"time"

	"github.com/janus-project/janus/domain"
)

type fakeAccessMapReader struct {
	from, to time.Time
	top      int
	result   domain.AccessMap
	err      error
}

func (f *fakeAccessMapReader) AccessMap(from, to time.Time, top int) (domain.AccessMap, error) {
	f.from, f.to, f.top = from, to, top
	return f.result, f.err
}

func newTestAccessMap(reader domain.AccessMapReader) *AccessMapService {
	s := NewAccessMapService(reader)
	s.now = func() time.Time { return time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC) }
	return s
}

func TestAccessMapSetsPeriodAndTopCities(t *testing.T) {
	reader := &fakeAccessMapReader{result: domain.AccessMap{
		Countries: []domain.CountryAccess{{CountryCode: "PT", IPs: 2}},
		Cities:    []domain.CityAccess{{City: "Lisbon", IPs: 2}},
	}}
	m, err := newTestAccessMap(reader).Map(domain.AccessPeriodWeek)
	if err != nil {
		t.Fatalf("Map: %v", err)
	}
	wantFrom := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	wantTo := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	if !reader.from.Equal(wantFrom) || !reader.to.Equal(wantTo) {
		t.Errorf("period = %v..%v, want %v..%v", reader.from, reader.to, wantFrom, wantTo)
	}
	if reader.top != domain.AccessMapTopCities {
		t.Errorf("topCities = %d, want %d", reader.top, domain.AccessMapTopCities)
	}
	if len(m.Countries) != 1 || len(m.Cities) != 1 {
		t.Errorf("map = %+v, want the reader's result", m)
	}
}

func TestAccessMapReturnsReaderError(t *testing.T) {
	boom := errors.New("boom")
	if _, err := newTestAccessMap(&fakeAccessMapReader{err: boom}).Map(domain.AccessPeriodToday); !errors.Is(err, boom) {
		t.Errorf("err = %v, want %v", err, boom)
	}
}

func TestAccessMapNilSlicesBecomeEmpty(t *testing.T) {
	m, err := newTestAccessMap(&fakeAccessMapReader{}).Map(domain.AccessPeriodToday)
	if err != nil {
		t.Fatalf("Map: %v", err)
	}
	if m.Countries == nil || m.Cities == nil {
		t.Errorf("map = %+v, want empty non-nil slices", m)
	}
}
