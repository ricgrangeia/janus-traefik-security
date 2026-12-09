package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"testing/fstest"
	"time"

	"github.com/janus-project/janus/domain"
	"github.com/janus-project/janus/internal/app"
)

type fakeAccessMapReader struct {
	from, to time.Time
	top      int
	err      error
}

func (f *fakeAccessMapReader) AccessMap(from, to time.Time, top int) (domain.AccessMap, error) {
	f.from, f.to, f.top = from, to, top
	if f.err != nil {
		return domain.AccessMap{}, f.err
	}
	return domain.AccessMap{
		Countries: []domain.CountryAccess{{CountryCode: "PT", CountryName: "Portugal", IPs: 2, Requests: 15}},
		Cities: []domain.CityAccess{{CountryCode: "PT", CountryName: "Portugal", City: "Lisbon",
			Latitude: 38.72, Longitude: -9.14, IPs: 2, Requests: 15}},
	}, nil
}

func newAccessMapTestServer(reader *fakeAccessMapReader) *Server {
	return &Server{AccessMap: app.NewAccessMapService(reader), StaticFS: fstest.MapFS{}}
}

func assertKeys(t *testing.T, label string, raw json.RawMessage, keys ...string) {
	t.Helper()
	var items []map[string]any
	if err := json.Unmarshal(raw, &items); err != nil || len(items) != 1 {
		t.Fatalf("%s = %s, err %v", label, raw, err)
	}
	for _, k := range keys {
		if _, ok := items[0][k]; !ok {
			t.Errorf("%s item has no %q", label, k)
		}
	}
}

func TestAccessMapDefaults(t *testing.T) {
	reader := &fakeAccessMapReader{}
	rec := doAccess(t, newAccessMapTestServer(reader), http.MethodGet, "/api/v1/access/map")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	today := domain.DayOf(time.Now())
	if !reader.from.Equal(today) || !reader.to.Equal(today) || reader.top != domain.AccessMapTopCities {
		t.Errorf("reader got %v..%v top %d, want today..today top %d", reader.from, reader.to, reader.top, domain.AccessMapTopCities)
	}

	var body map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	assertKeys(t, "countries", body["countries"], "country_code", "country_name", "ips", "requests")
	assertKeys(t, "cities", body["cities"], "country_code", "country_name", "city", "latitude", "longitude", "ips", "requests")
}

func TestAccessMapPeriod(t *testing.T) {
	reader := &fakeAccessMapReader{}
	if rec := doAccess(t, newAccessMapTestServer(reader), http.MethodGet, "/api/v1/access/map?days=30"); rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	if want := domain.DayOf(time.Now()).AddDate(0, 0, -29); !reader.from.Equal(want) {
		t.Errorf("from = %v, want %v", reader.from, want)
	}
}

func TestAccessMapRejectsInvalidDays(t *testing.T) {
	for _, query := range []string{"days=2", "days=x", "days=-7"} {
		rec := doAccess(t, newAccessMapTestServer(&fakeAccessMapReader{}), http.MethodGet, "/api/v1/access/map?"+query)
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

func TestAccessMapReaderErrors(t *testing.T) {
	cases := []struct {
		err  error
		want int
	}{
		{domain.ErrInvalidAccessQuery, http.StatusBadRequest},
		{errors.New("disk I/O error"), http.StatusInternalServerError},
	}
	for _, c := range cases {
		rec := doAccess(t, newAccessMapTestServer(&fakeAccessMapReader{err: c.err}), http.MethodGet, "/api/v1/access/map")
		if rec.Code != c.want {
			t.Errorf("reader error %v: status = %d, want %d", c.err, rec.Code, c.want)
		}
	}
}

func TestAccessMapWithoutDatabase(t *testing.T) {
	s := &Server{StaticFS: fstest.MapFS{}}
	if rec := doAccess(t, s, http.MethodGet, "/api/v1/access/map"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", rec.Code)
	}
}

func TestAccessMapWrongMethod(t *testing.T) {
	rec := doAccess(t, newAccessMapTestServer(&fakeAccessMapReader{}), http.MethodPost, "/api/v1/access/map")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", rec.Code)
	}
}
