package pulse

import (
	"fmt"
	"testing"
	"time"
)

var start = time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)

func metrics(ok, notFound, failed int) string {
	return fmt.Sprintf(`# HELP traefik_service_requests_total
traefik_entrypoint_requests_total{entrypoint="web",code="500"} 999
traefik_service_requests_total{service="api@docker",code="200",method="GET",protocol="http"} %d
traefik_service_requests_total{service="api@docker",code="404",method="GET",protocol="http"} %d
traefik_service_requests_total{service="api@docker",code="500",method="GET",protocol="http"} %d
`, ok, notFound, failed)
}

func TestAlertUsesOnlyNewRequests(t *testing.T) {
	m := NewMonitor(0.10)
	if got := m.observeAt(metrics(1_000_000, 0, 0), start); len(got) != 0 {
		t.Fatalf("alert without a reading to compare with: %+v", got)
	}
	got := m.observeAt(metrics(1_000_080, 15, 5), start.Add(time.Minute))
	if len(got) != 1 {
		t.Fatalf("got %d alerts, want 1", len(got))
	}
	a := got[0]
	if a.ServiceName != "api@docker" || a.Total != 100 || a.Count4xx != 15 || a.Count5xx != 5 || a.ErrorRate != 0.20 {
		t.Errorf("alert = %+v", a)
	}
}

func TestOldErrorsLeaveTheWindow(t *testing.T) {
	m := NewMonitor(0.10)
	m.observeAt(metrics(0, 0, 0), start)
	if got := m.observeAt(metrics(0, 0, 50_000), start.Add(time.Minute)); len(got) != 1 {
		t.Fatalf("got %d alerts during the errors, want 1", len(got))
	}
	for i := 2; i <= 6; i++ {
		got := m.observeAt(metrics(100*i, 0, 50_000), start.Add(time.Duration(i)*time.Minute))
		if want := i < 6; (len(got) == 1) != want {
			t.Errorf("minute %d: alerts = %+v, want alert = %v", i, got, want)
		}
	}
}

func TestThresholdAndMinimumRequests(t *testing.T) {
	for _, tc := range []struct {
		name       string
		threshold  float64
		ok, failed int
		want       int
	}{
		{"below threshold", 0.10, 95, 5, 0},
		{"zero threshold means 10%", 0, 91, 9, 0},
		{"at the threshold", 0, 90, 10, 1},
		{"too few requests", 0.10, 0, 19, 0},
	} {
		m := NewMonitor(tc.threshold)
		m.observeAt("", start)
		if got := m.observeAt(metrics(tc.ok, 0, tc.failed), start.Add(time.Minute)); len(got) != tc.want {
			t.Errorf("%s: %d alerts, want %d", tc.name, len(got), tc.want)
		}
	}
}

func TestTraefikRestart(t *testing.T) {
	m := NewMonitor(0.10)
	m.observeAt(metrics(1_000_000, 0, 10), start)
	got := m.observeAt(metrics(50, 0, 50), start.Add(time.Minute))
	if len(got) != 1 || got[0].Total != 100 || got[0].ErrorRate != 0.5 {
		t.Errorf("after restart = %+v, want 50%% of 100 requests", got)
	}
}

func TestFrequentReadingsAreNotKept(t *testing.T) {
	m := NewMonitor(0.10)
	for i := range 3600 {
		m.observeAt(metrics(i, 0, 0), start.Add(time.Duration(i)*time.Second))
	}
	if len(m.samples) > 12 {
		t.Errorf("%d samples kept", len(m.samples))
	}
}

func TestParseRequestsLine(t *testing.T) {
	svc, code, val, ok := parseRequestsLine(`traefik_service_requests_total{service="x@docker",code="404"} 42`)
	if !ok || svc != "x@docker" || code != 404 || val != 42 {
		t.Fatalf("parse: svc=%q code=%d val=%v ok=%v", svc, code, val, ok)
	}
}
