package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
	"time"

	"github.com/janus-project/janus/domain"
	"github.com/janus-project/janus/internal/app"
)

const blockedTestIP = "203.0.113.10"

type fakeAccessReader struct {
	last domain.AccessQuery
	err  error
}

func (f *fakeAccessReader) ListAccess(q domain.AccessQuery) ([]domain.IPAccessSummary, int, error) {
	f.last = q
	if f.err != nil {
		return nil, 0, f.err
	}
	return []domain.IPAccessSummary{{
		IP:             blockedTestIP,
		Requests:       10,
		Count4xx:       3,
		LastSeen:       time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC),
		Classification: domain.Classification{Verdict: domain.VerdictHostile, Source: domain.VerdictSourceAI},
	}}, 1, nil
}

func (f *fakeAccessReader) AccessCountries(time.Time, time.Time) ([]domain.CountryAccess, error) {
	return []domain.CountryAccess{{CountryCode: "PT", CountryName: "Portugal", IPs: 1, Requests: 10}}, nil
}

func newAccessTestServer(reader *fakeAccessReader) *Server {
	isBlocked := func(ip string) bool { return ip == blockedTestIP }
	return &Server{AccessQuery: app.NewAccessQueryService(reader, isBlocked), StaticFS: fstest.MapFS{}}
}

func doAccess(t *testing.T, s *Server, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec
}

func TestAccessDefaults(t *testing.T) {
	reader := &fakeAccessReader{}
	rec := doAccess(t, newAccessTestServer(reader), http.MethodGet, "/api/v1/access")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}

	today := domain.DayOf(time.Now())
	q := reader.last
	if q.Sort != domain.AccessSortRequests || q.Order != domain.SortDesc || q.Page != 1 ||
		q.PageSize != domain.DefaultAccessPageSize || !q.From.Equal(today) || !q.To.Equal(today) {
		t.Errorf("query = %+v, want defaults for today", q)
	}

	var body map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	for _, k := range []string{"items", "total", "page", "page_size", "countries"} {
		if _, ok := body[k]; !ok {
			t.Errorf("response has no %q", k)
		}
	}
	var items []map[string]any
	if err := json.Unmarshal(body["items"], &items); err != nil || len(items) != 1 {
		t.Fatalf("items = %s, err %v", body["items"], err)
	}
	for _, k := range []string{"error_rate", "verdict", "verdict_source", "last_seen"} {
		if _, ok := items[0][k]; !ok {
			t.Errorf("item has no %q", k)
		}
	}
	if items[0]["blocked"] != true {
		t.Errorf("blocked = %v, want true", items[0]["blocked"])
	}
}

func TestAccessPassesParameters(t *testing.T) {
	reader := &fakeAccessReader{}
	target := "/api/v1/access?days=30&country=pt&verdict=hostile&sort=last_seen&order=asc&page=2&page_size=10&ai_bot=training"
	if rec := doAccess(t, newAccessTestServer(reader), http.MethodGet, target); rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	q := reader.last
	wantFrom := domain.DayOf(time.Now()).AddDate(0, 0, -29)
	if q.Country != "PT" || q.AIBot != "training" || q.Verdict != domain.VerdictHostile || q.Sort != domain.AccessSortLastSeen ||
		q.Order != domain.SortAsc || q.Page != 2 || q.PageSize != 10 || !q.From.Equal(wantFrom) {
		t.Errorf("query = %+v", q)
	}
}

func TestAccessRejectsInvalidParameters(t *testing.T) {
	for _, query := range []string{
		"days=2", "days=x", "country=PRT", "verdict=bad", "sort=password", "sort=requests%3BDROP",
		"order=up", "page=0", "page=-1", "page_size=0", "page_size=201", "ai_bot=GPTBot",
	} {
		rec := doAccess(t, newAccessTestServer(&fakeAccessReader{}), http.MethodGet, "/api/v1/access?"+query)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", query, rec.Code)
			continue
		}
		var body map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["error"] == "" {
			t.Errorf("%s: body %s has no error", query, rec.Body)
		}
	}
}

func TestAccessReaderErrors(t *testing.T) {
	cases := []struct {
		err  error
		want int
	}{
		{domain.ErrInvalidAccessQuery, http.StatusBadRequest},
		{errors.New("disk I/O error"), http.StatusInternalServerError},
	}
	for _, c := range cases {
		rec := doAccess(t, newAccessTestServer(&fakeAccessReader{err: c.err}), http.MethodGet, "/api/v1/access")
		if rec.Code != c.want {
			t.Errorf("reader error %v: status = %d, want %d", c.err, rec.Code, c.want)
		}
	}
}

func TestAccessWithoutDatabase(t *testing.T) {
	s := &Server{StaticFS: fstest.MapFS{}}
	if rec := doAccess(t, s, http.MethodGet, "/api/v1/access"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", rec.Code)
	}
}

func TestAccessWrongMethod(t *testing.T) {
	rec := doAccess(t, newAccessTestServer(&fakeAccessReader{}), http.MethodPost, "/api/v1/access")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", rec.Code)
	}
}
