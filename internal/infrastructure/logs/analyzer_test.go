package logs

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/janus-project/janus/domain"
)

func TestAggregateByIPDay(t *testing.T) {
	beforeMidnight := time.Date(2026, 12, 8, 23, 59, 59, 0, time.UTC)
	afterMidnight := time.Date(2026, 12, 9, 0, 0, 1, 0, time.UTC)
	reqs := []parsedRequest{
		{ip: "1.1.1.1", status: 200, router: "web", path: "/login?next=/admin", ua: "curl/8.0", ts: beforeMidnight.Add(-time.Hour)},
		{ip: "1.1.1.1", status: 404, router: "web", path: "/.env", ua: "curl/8.0", ts: beforeMidnight},
		{ip: "1.1.1.1", status: 503, router: "api", ts: afterMidnight},
		{ip: "2.2.2.2", status: 200, router: "", ts: beforeMidnight},
	}

	got := aggregateByIPDay(reqs)
	if len(got) != 3 {
		t.Fatalf("got %d groups, want 3: %+v", len(got), got)
	}
	byKey := make(map[string]domain.IPDayTraffic)
	for _, g := range got {
		byKey[g.Day.Format("2006-01-02")+" "+g.IP] = g
	}

	a := byKey["2026-12-08 1.1.1.1"]
	if a.Requests != 2 || a.Count2xx != 1 || a.Count4xx != 1 || a.Routers["web"] != 2 || !a.LastSeen.Equal(beforeMidnight) {
		t.Errorf("1.1.1.1 on 12-08 = %+v", a)
	}
	if !a.ScanProbe {
		t.Error("1.1.1.1 on 12-08: ScanProbe = false after /.env")
	}
	if len(a.Paths) != 2 || a.Paths["/login"] != 1 || a.Paths["/.env"] != 1 {
		t.Errorf("1.1.1.1 on 12-08 paths = %v, want /login:1 /.env:1", a.Paths)
	}
	if len(a.UserAgents) != 1 || a.UserAgents["curl/8.0"] != 2 {
		t.Errorf("1.1.1.1 on 12-08 user agents = %v, want curl/8.0:2", a.UserAgents)
	}
	b := byKey["2026-12-09 1.1.1.1"]
	if b.Requests != 1 || b.Count5xx != 1 || b.Routers["api"] != 1 || !b.LastSeen.Equal(afterMidnight) {
		t.Errorf("1.1.1.1 on 12-09 = %+v", b)
	}
	if b.ScanProbe {
		t.Error("1.1.1.1 on 12-09: ScanProbe = true without a scan path")
	}
	c := byKey["2026-12-08 2.2.2.2"]
	if c.Requests != 1 || c.Count2xx != 1 || len(c.Routers) != 0 || c.ScanProbe {
		t.Errorf("2.2.2.2 on 12-08 = %+v", c)
	}
}

func TestPollNotifiesCycleListener(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	// A non-empty file makes the first poll a cold start that moves the offset
	// past it; with an empty file the offset stays 0 and the next poll would
	// skip the new lines as a cold start too.
	if err := os.WriteFile(path, []byte("\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var received [][]domain.IPDayTraffic
	a := NewTrafficAnalyzer(path, time.Minute).WithCycleListener(func(batch []domain.IPDayTraffic) {
		received = append(received, batch)
	})
	a.poll()
	if len(received) != 0 {
		t.Fatalf("listener called on cold start: %+v", received)
	}

	now := time.Now().UTC().Truncate(time.Second)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, status := range []int{200, 200, 404, 500, 302} {
		line, _ := json.Marshal(analyzerEntry{
			ClientAddr:       "1.2.3.4:5555",
			DownstreamStatus: status,
			RouterName:       "web",
			StartUTC:         now.Format(time.RFC3339Nano),
		})
		f.Write(append(line, '\n'))
	}
	f.WriteString("not json\n")
	f.Close()

	a.poll()

	if len(received) != 1 || len(received[0]) != 1 {
		t.Fatalf("received = %+v, want one batch with one group", received)
	}
	g := received[0][0]
	if g.IP != "1.2.3.4" || g.Requests != 5 || g.Count2xx != 2 || g.Count4xx != 1 || g.Count5xx != 1 ||
		g.Routers["web"] != 5 || !g.Day.Equal(domain.DayOf(now)) || !g.LastSeen.Equal(now) {
		t.Errorf("group = %+v", g)
	}

	s, ok := a.StatsForIP("1.2.3.4")
	if !ok {
		t.Fatal("StatsForIP: IP not tracked")
	}
	if s.Total != 5 || s.Count2xx != 2 || s.Count4xx != 1 || s.Count5xx != 1 || s.TopRouter != "web" || !s.LastSeen.Equal(now) {
		t.Errorf("StatsForIP = %+v", s)
	}
}
