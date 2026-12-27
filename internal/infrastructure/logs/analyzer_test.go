package logs

import (
	"encoding/json"
	"fmt"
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

// A blocked IP that keeps trying is not a new attack, even just after its block ended, and the
// copy of a router counts as the router itself.
func TestJanusRoutersInTheLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	a := NewTrafficAnalyzer(path, time.Minute).WithBlockedCheck(func(string, time.Time) bool { return false })
	a.poll()
	line := `{"ClientAddr":"1.2.3.4:1","DownstreamStatus":%d,"RouterName":"%s","StartUTC":"` + time.Now().UTC().Format(time.RFC3339) + `"}` + "\n"
	log := fmt.Sprintf(line, 403, "janus-block@file") + fmt.Sprintf(line, 200, "janus-site-app.docker@file") + fmt.Sprintf(line, 200, "janus-trap-app.docker@file")
	if err := os.WriteFile(path, []byte(log), 0o644); err != nil {
		t.Fatal(err)
	}
	a.poll()
	if got, _ := a.StatsForIP("1.2.3.4"); got.Total != 1 || got.Count4xx != 0 || got.TopRouter != "app@docker" {
		t.Errorf("stats = %+v, want one good request to app@docker", got)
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

// analyzerWithLog returns an analyzer past its cold start and a function that logs a
// request of 1.2.3.4 as Traefik would. An empty service means a middleware answered.
func analyzerWithLog(t *testing.T) (*TrafficAnalyzer, func(at time.Time, status int, service string)) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "access.log")
	if err := os.WriteFile(path, []byte("\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := NewTrafficAnalyzer(path, time.Minute)
	a.poll()
	return a, func(at time.Time, status int, service string) {
		t.Helper()
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := json.NewEncoder(f).Encode(analyzerEntry{
			ClientAddr: "1.2.3.4:5555", DownstreamStatus: status, ServiceName: service,
			StartUTC: at.Format(time.RFC3339Nano),
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWindowSlidesWhileIPStaysActive(t *testing.T) {
	a, _ := analyzerWithLog(t)
	now := time.Now().UTC()
	c := &ipCounter{buckets: map[int64]*trafficBucket{}}
	for range 100 {
		c.add(parsedRequest{status: 404, ts: now.Add(-5 * time.Hour)})
	}
	for range 10 {
		c.add(parsedRequest{status: 200, ts: now})
	}
	a.counts["1.2.3.4"] = c
	a.purgeOld()

	s, _ := a.StatsForIP("1.2.3.4")
	if s.Total != 10 || s.ErrorRate != 0 {
		t.Errorf("total = %d, error rate = %.2f; want only the 10 recent requests", s.Total, s.ErrorRate)
	}
	if errs, n4xx, _ := a.RecentErrors("1.2.3.4", 50); len(errs) != 0 || n4xx != 0 {
		t.Errorf("old errors still listed: %d samples, %d 4xx", len(errs), n4xx)
	}
}

func TestGateRefusalsDoNotCount(t *testing.T) {
	a, log := analyzerWithLog(t)
	now := time.Now().UTC()
	blockedAt := now.Add(-time.Minute)
	a.WithBlockedCheck(func(_ string, at time.Time) bool { return !at.Before(blockedAt) })

	log(now.Add(-2*time.Minute), 403, "") // before the block: another middleware refused it
	log(now, 403, "")                     // the gate
	log(now, 403, "app@docker")           // the application itself
	log(now, 401, "")                     // another middleware
	a.poll()

	if s, _ := a.StatsForIP("1.2.3.4"); s.Total != 3 || s.Count4xx != 3 {
		t.Errorf("total = %d, 4xx = %d; want 3 with only the gate refusal left out", s.Total, s.Count4xx)
	}
}

func TestForgetRestartsStatistics(t *testing.T) {
	a, log := analyzerWithLog(t)
	now := time.Now().UTC()
	log(now.Add(-10*time.Minute), 404, "app@docker")
	a.poll()
	a.Forget("1.2.3.4", now.Add(-time.Minute))
	if _, ok := a.StatsForIP("1.2.3.4"); ok {
		t.Fatal("statistics kept after Forget")
	}
	log(now.Add(-2*time.Minute), 403, "") // read late, but belongs to the ended block
	log(now, 404, "app@docker")
	a.poll()
	if s, _ := a.StatsForIP("1.2.3.4"); s.Total != 1 {
		t.Errorf("total = %d, want only the request made after the block ended", s.Total)
	}
}

func TestAnalyzerFindsAIBotsPastTheStoredUserAgent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var got []domain.IPDayTraffic
	a := NewTrafficAnalyzer(path, time.Minute).WithCycleListener(func(b []domain.IPDayTraffic) { got = b })
	a.poll()
	line, _ := json.Marshal(analyzerEntry{
		ClientAddr: "1.2.3.4:5555", DownstreamStatus: 200, RouterName: "janus-site-web.docker@file",
		StartUTC:  time.Now().UTC().Format(time.RFC3339Nano),
		UserAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36; compatible; OAI-SearchBot/1.4; +https://openai.com/searchbot",
	})
	if err := os.WriteFile(path, append(line, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	a.poll()
	want := domain.AIBotHit{Bot: "OAI-SearchBot", Router: "web@docker"}
	if len(got) != 1 || got[0].AIBots[want] != 1 {
		t.Errorf("batch = %+v, want one request of %+v", got, want)
	}
}

func TestRefusedAIBotIsNotAnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var got []domain.IPDayTraffic
	a := NewTrafficAnalyzer(path, time.Minute).WithCycleListener(func(b []domain.IPDayTraffic) { got = b })
	a.poll()
	line, _ := json.Marshal(analyzerEntry{
		ClientAddr: "1.2.3.4:5555", DownstreamStatus: 403, RouterName: "janus-bots-web.docker@file",
		StartUTC: time.Now().UTC().Format(time.RFC3339Nano), UserAgent: "GPTBot/1.4",
	})
	if err := os.WriteFile(path, append(line, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	a.poll()
	hit := domain.AIBotHit{Bot: "GPTBot", Router: "web@docker", Refused: true}
	if len(got) != 1 || got[0].Requests != 1 || got[0].Count4xx != 0 || got[0].AIBots[hit] != 1 || got[0].Routers["web@docker"] != 1 {
		t.Errorf("batch = %+v", got)
	}
	if _, tracked := a.StatsForIP("1.2.3.4"); tracked {
		t.Error("the refusal counts as evidence against the IP")
	}
}
