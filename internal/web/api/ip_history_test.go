package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/janus-project/janus/domain"
	"github.com/janus-project/janus/internal/app"
)

type fakeIPHistoryReader struct {
	ip       string
	from, to time.Time
	topN     int
	empty    bool
	path     string
	err      error
}

func (f *fakeIPHistoryReader) IPHistory(ip string, from, to time.Time, topN int) (domain.IPHistory, error) {
	f.ip, f.from, f.to, f.topN = ip, from, to, topN
	if f.err != nil || f.empty {
		return domain.IPHistory{IP: ip}, f.err
	}
	path := f.path
	if path == "" {
		path = "/.env"
	}
	return domain.IPHistory{
		IP:       ip,
		Location: domain.IPLocation{CountryCode: "CN", CountryName: "China", City: "Shanghai", ASN: 4134, ASNOrg: "Chinanet"},
		Days: []domain.IPDayHistory{{Day: to, Requests: 120, Count4xx: 120,
			Classification: domain.Classification{Verdict: domain.VerdictHostile, Source: domain.VerdictSourceAI}}},
		TopPaths:      []domain.KeyCount{{Value: path, Requests: 70}},
		TopUserAgents: []domain.KeyCount{{Value: "curl/8.0", Requests: 50}},
	}, nil
}

type fakeShieldEventReader struct{}

func (fakeShieldEventReader) AddShieldEvent(domain.ShieldEvent) error { return nil }

func (fakeShieldEventReader) ShieldEvents(ip string, _ time.Time, _ int) ([]domain.ShieldEvent, error) {
	return []domain.ShieldEvent{{IP: ip, Action: domain.ShieldActionBlock, Origin: domain.ShieldOriginAuto,
		DurationMin: 30, At: time.Now().UTC()}}, nil
}

func newIPHistoryTestServer(reader *fakeIPHistoryReader) *Server {
	never := func(string) bool { return false }
	return &Server{IPHistory: app.NewIPHistoryService(reader, fakeShieldEventReader{}, never, never), StaticFS: fstest.MapFS{}}
}

func TestIPHistoryDefaultsAndFields(t *testing.T) {
	reader := &fakeIPHistoryReader{}
	rec := doAccess(t, newIPHistoryTestServer(reader), http.MethodGet, "/api/v1/access/ip/203.0.113.10")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	today := domain.DayOf(time.Now())
	if reader.ip != "203.0.113.10" || !reader.from.Equal(today.AddDate(0, 0, -89)) || !reader.to.Equal(today) ||
		reader.topN != domain.IPHistoryTopKeys {
		t.Errorf("reader got %s %v..%v top %d", reader.ip, reader.from, reader.to, reader.topN)
	}

	var body map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	for _, k := range []string{"ip", "from", "to", "country_code", "country_name", "city", "asn", "asn_org",
		"blocked", "trusted", "days", "top_paths", "top_user_agents", "shield_events"} {
		if _, ok := body[k]; !ok {
			t.Errorf("response has no %q", k)
		}
	}
	if want := `"` + today.Format("2006-01-02") + `"`; string(body["to"]) != want {
		t.Errorf("to = %s, want %s", body["to"], want)
	}
	assertKeys(t, "days", body["days"], "day", "requests", "count_4xx", "count_5xx", "verdict", "verdict_source")
	assertKeys(t, "top_paths", body["top_paths"], "value", "requests")
	assertKeys(t, "top_user_agents", body["top_user_agents"], "value", "requests")
	assertKeys(t, "shield_events", body["shield_events"], "action", "origin", "duration_min", "at")
}

func TestIPHistoryIPv6(t *testing.T) {
	for _, c := range []struct{ path, want string }{
		{"/api/v1/access/ip/2001:db8::1", "2001:db8::1"},
		{"/api/v1/access/ip/2001:DB8::1", "2001:db8::1"},
	} {
		reader := &fakeIPHistoryReader{}
		if rec := doAccess(t, newIPHistoryTestServer(reader), http.MethodGet, c.path); rec.Code != http.StatusOK {
			t.Errorf("%s: status = %d, body %s", c.path, rec.Code, rec.Body)
		}
		if reader.ip != c.want {
			t.Errorf("%s: reader got %q, want %q", c.path, reader.ip, c.want)
		}
	}
}

func TestIPHistoryRejectsInvalidInput(t *testing.T) {
	for _, path := range []string{
		"/api/v1/access/ip/1.2.3",
		"/api/v1/access/ip/abc",
		"/api/v1/access/ip/fe80::1%25eth0",
		"/api/v1/access/ip/1.2.3.4%20",
		"/api/v1/access/ip/203.0.113.10?days=2",
	} {
		rec := doAccess(t, newIPHistoryTestServer(&fakeIPHistoryReader{}), http.MethodGet, path)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", path, rec.Code)
		}
	}
}

func TestIPHistoryStatusCodes(t *testing.T) {
	cases := []struct {
		name   string
		server *Server
		method string
		want   int
	}{
		{"no days", newIPHistoryTestServer(&fakeIPHistoryReader{empty: true}), http.MethodGet, http.StatusNotFound},
		{"reader error", newIPHistoryTestServer(&fakeIPHistoryReader{err: errors.New("boom")}), http.MethodGet, http.StatusInternalServerError},
		{"no database", &Server{StaticFS: fstest.MapFS{}}, http.MethodGet, http.StatusServiceUnavailable},
		{"POST", newIPHistoryTestServer(&fakeIPHistoryReader{}), http.MethodPost, http.StatusMethodNotAllowed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := doAccess(t, c.server, c.method, "/api/v1/access/ip/203.0.113.10")
			if rec.Code != c.want {
				t.Fatalf("status = %d, want %d, body %s", rec.Code, c.want, rec.Body)
			}
			var body map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["error"] == "" {
				t.Errorf("body = %s, want an error message", rec.Body)
			}
		})
	}
}

func TestIPHistoryEscapesHTMLInJSON(t *testing.T) {
	reader := &fakeIPHistoryReader{path: "/<script>alert(1)</script>"}
	rec := doAccess(t, newIPHistoryTestServer(reader), http.MethodGet, "/api/v1/access/ip/203.0.113.10")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `\u003cscript`) || strings.Contains(body, "<script") {
		t.Errorf("body not HTML-escaped: %s", body)
	}
}
