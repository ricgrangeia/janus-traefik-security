package app

import (
	"errors"
	"testing"
	"time"

	"github.com/janus-project/janus/domain"
)

type fakeAccessReader struct {
	last      domain.AccessQuery
	items     []domain.IPAccessSummary
	countries []domain.CountryAccess
	err       error
}

func (f *fakeAccessReader) ListAccess(q domain.AccessQuery) ([]domain.IPAccessSummary, int, error) {
	f.last = q
	return f.items, len(f.items), f.err
}

func (f *fakeAccessReader) AccessCountries(time.Time, time.Time) ([]domain.CountryAccess, error) {
	return f.countries, nil
}

func newTestAccessQuery(reader domain.IPAccessReader, isBlocked func(string) bool) *AccessQueryService {
	s := NewAccessQueryService(reader, isBlocked)
	s.now = func() time.Time { return time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC) }
	return s
}

func TestAccessQueryListSetsPeriodAndBlocked(t *testing.T) {
	reader := &fakeAccessReader{
		items:     []domain.IPAccessSummary{{IP: "1.1.1.1"}, {IP: "2.2.2.2"}},
		countries: []domain.CountryAccess{{CountryCode: "PT", IPs: 2}},
	}
	s := newTestAccessQuery(reader, func(ip string) bool { return ip == "2.2.2.2" })

	page, err := s.List(domain.AccessPeriodWeek, domain.AccessQuery{Page: 1, PageSize: 50})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	wantFrom := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	wantTo := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	if !reader.last.From.Equal(wantFrom) || !reader.last.To.Equal(wantTo) {
		t.Errorf("query period = %v..%v, want %v..%v", reader.last.From, reader.last.To, wantFrom, wantTo)
	}
	if len(page.Items) != 2 || page.Items[0].Blocked || !page.Items[1].Blocked {
		t.Errorf("items = %+v, want only 2.2.2.2 blocked", page.Items)
	}
	if page.Total != 2 || page.Page != 1 || page.PageSize != 50 || len(page.Countries) != 1 {
		t.Errorf("page = %+v", page)
	}
}

func TestAccessQueryListReturnsReaderError(t *testing.T) {
	boom := errors.New("boom")
	s := newTestAccessQuery(&fakeAccessReader{err: boom}, nil)
	if _, err := s.List(domain.AccessPeriodToday, domain.AccessQuery{}); !errors.Is(err, boom) {
		t.Errorf("err = %v, want %v", err, boom)
	}
}

func TestAccessQueryListEmptyIsNotNil(t *testing.T) {
	s := newTestAccessQuery(&fakeAccessReader{}, nil)
	page, err := s.List(domain.AccessPeriodToday, domain.AccessQuery{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if page.Items == nil || page.Countries == nil || len(page.Items) != 0 || len(page.Countries) != 0 {
		t.Errorf("Items = %#v, Countries = %#v, want empty non-nil slices", page.Items, page.Countries)
	}
}
