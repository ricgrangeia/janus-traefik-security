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

type fakeSpikeAlertRepo struct {
	alerts []domain.SpikeAlert
	err    error
}

func (f *fakeSpikeAlertRepo) AddSpikeAlert(domain.SpikeAlert) error { return nil }

func (f *fakeSpikeAlertRepo) SpikeAlertsSince(time.Time) ([]domain.SpikeAlert, error) {
	if f.err != nil {
		return nil, f.err
	}
	return append([]domain.SpikeAlert{}, f.alerts...), nil
}

func (f *fakeSpikeAlertRepo) PurgeSpikeAlertsBefore(time.Time) (int64, error) { return 0, nil }

type noHourlyTraffic struct{}

func (noHourlyTraffic) HourlyComparison(time.Time, int) ([]domain.HourlyComparison, error) {
	return nil, nil
}

func newSpikeAlertsTestServer(repo *fakeSpikeAlertRepo) *Server {
	svc := app.NewSpikeAlertService(noHourlyTraffic{}, repo, domain.SpikeRule{})
	return &Server{SpikeAlerts: svc, StaticFS: fstest.MapFS{}}
}

func TestSpikeAlertsList(t *testing.T) {
	now := time.Now().UTC()
	repo := &fakeSpikeAlertRepo{alerts: []domain.SpikeAlert{{
		Dimension: domain.TrafficDimensionCountry, Key: "RU", Label: "Russia",
		Hour: domain.HourOf(now), Requests: 250, Baseline: 10, At: now.Add(-10 * time.Minute),
	}}}
	rec := doAccess(t, newSpikeAlertsTestServer(repo), http.MethodGet, "/api/v1/access/alerts")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	assertKeys(t, "alerts", body["alerts"], "dimension", "key", "label", "hour", "requests", "baseline", "at", "active")
	var items []SpikeAlertDTO
	if err := json.Unmarshal(body["alerts"], &items); err != nil || !items[0].Active || items[0].Dimension != "COUNTRY" {
		t.Errorf("alerts = %+v, err %v; want an active COUNTRY alert", items, err)
	}
}

func TestSpikeAlertsEmpty(t *testing.T) {
	rec := doAccess(t, newSpikeAlertsTestServer(&fakeSpikeAlertRepo{}), http.MethodGet, "/api/v1/access/alerts")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"alerts":[]`) {
		t.Errorf("status = %d, body %s; want 200 with \"alerts\":[]", rec.Code, rec.Body)
	}
}

func TestSpikeAlertsDisabled(t *testing.T) {
	rec := doAccess(t, &Server{StaticFS: fstest.MapFS{}}, http.MethodGet, "/api/v1/access/alerts")
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", rec.Code)
	}
}

func TestSpikeAlertsRejectsPost(t *testing.T) {
	rec := doAccess(t, newSpikeAlertsTestServer(&fakeSpikeAlertRepo{}), http.MethodPost, "/api/v1/access/alerts")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", rec.Code)
	}
}

func TestSpikeAlertsRepositoryError(t *testing.T) {
	rec := doAccess(t, newSpikeAlertsTestServer(&fakeSpikeAlertRepo{err: errors.New("db locked")}), http.MethodGet, "/api/v1/access/alerts")
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", rec.Code)
	}
}
