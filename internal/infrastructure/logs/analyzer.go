package logs

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/janus-project/janus/domain"
)

// IPStats aggregates access patterns for a single IP over the retention window.
type IPStats struct {
	IP            string
	Total         int
	Count2xx      int
	Count4xx      int
	Count5xx      int
	ErrorRate     float64 // (4xx+5xx) / total
	TopRouter     string
	TopPaths      []KVCount  // up to 3 most-hit paths
	TopStatuses   []IntCount // status code histogram, top 3
	TopUserAgents []KVCount  // up to 2 most-seen UAs
	LastSeen      time.Time
}

// KVCount is a (string, count) tuple used for top-N histograms in IPStats.
type KVCount struct {
	Key   string
	Count int
}

// IntCount is a (int, count) tuple used for status-code histograms in IPStats.
type IntCount struct {
	Code  int
	Count int
}

// ErrorSample is one 4xx/5xx request captured for diagnostic display.
type ErrorSample struct {
	Status int       `json:"Status"`
	Method string    `json:"Method"`
	Path   string    `json:"Path"`
	Time   time.Time `json:"Time"`
}

// analyzerEntry mirrors all fields Janus reads from the Traefik access log.
type analyzerEntry struct {
	ClientAddr       string `json:"ClientAddr"`
	DownstreamStatus int    `json:"DownstreamStatus"`
	RequestPath      string `json:"RequestPath"`
	RequestMethod    string `json:"RequestMethod"`
	RouterName       string `json:"RouterName"`
	ServiceName      string `json:"ServiceName"` // empty when a middleware answered
	StartUTC         string `json:"StartUTC"`
	Time             string `json:"time"`
	UserAgent        string `json:"request_User-Agent"`
}

const (
	retentionPeriod       = time.Hour
	bucketSize            = 5 * time.Minute // granularity of the sliding window
	maxErrorSamplesPerIP  = 50              // ring-buffer cap
	maxPathsPerIP         = 64              // bounded map cap — new keys ignored past this
	maxUserAgentsPerIP    = 16
	analyzerMaxTrackedIPs = 1000 // hard cap; LRU eviction beyond this protects against bot-scan memory blow-up
)

// parsedRequest is one access log line reduced to the fields the analyzer uses.
type parsedRequest struct {
	ip     string
	status int
	method string
	path   string
	router string
	ua     string
	aiBot  string // name of the AI bot it claims to be, if any
	ts     time.Time

	botRefused bool // an AI bot refused by the options of the site

	noService bool // answered by a middleware, never reached the application
}

// trafficBucket holds the requests of one IP during one bucketSize slot.
type trafficBucket struct {
	total      int
	count2xx   int
	count4xx   int
	count5xx   int
	routers    map[string]int
	paths      map[string]int
	statuses   map[int]int
	userAgents map[string]int
}

func newTrafficBucket() *trafficBucket {
	return &trafficBucket{
		routers:    make(map[string]int),
		paths:      make(map[string]int),
		statuses:   make(map[int]int),
		userAgents: make(map[string]int),
	}
}

func (b *trafficBucket) add(r parsedRequest) {
	b.total++
	switch domain.ClassifyStatus(r.status) {
	case domain.Status2xx:
		b.count2xx++
	case domain.Status4xx:
		b.count4xx++
	case domain.Status5xx:
		b.count5xx++
	}
	if r.router != "" {
		b.routers[r.router]++
	}
	if r.path != "" {
		if _, exists := b.paths[r.path]; exists || len(b.paths) < maxPathsPerIP {
			b.paths[r.path]++
		}
	}
	if r.status > 0 {
		b.statuses[r.status]++
	}
	if r.ua != "" {
		ua := domain.TruncateUserAgent(r.ua)
		if _, exists := b.userAgents[ua]; exists || len(b.userAgents) < maxUserAgentsPerIP {
			b.userAgents[ua]++
		}
	}
}

func (b *trafficBucket) merge(o *trafficBucket) {
	b.total += o.total
	b.count2xx += o.count2xx
	b.count4xx += o.count4xx
	b.count5xx += o.count5xx
	addCounts(b.routers, o.routers)
	addCounts(b.paths, o.paths)
	addCounts(b.statuses, o.statuses)
	addCounts(b.userAgents, o.userAgents)
}

func addCounts[K comparable](dst, src map[K]int) {
	for k, n := range src {
		dst[k] += n
	}
}

// ipCounter keeps the traffic of one IP split by time slot, so old requests leave the
// window even while the IP stays active.
type ipCounter struct {
	buckets  map[int64]*trafficBucket // slot number (Unix time / bucketSize) → traffic
	lastSeen time.Time
	errors   []ErrorSample // bounded ring of recent 4xx/5xx
}

func (c *ipCounter) add(r parsedRequest) {
	slot := bucketSlot(r.ts)
	b := c.buckets[slot]
	if b == nil {
		b = newTrafficBucket()
		c.buckets[slot] = b
	}
	b.add(r)
	if r.ts.After(c.lastSeen) {
		c.lastSeen = r.ts
	}
	if r.status >= 400 {
		c.errors = append(c.errors, ErrorSample{Status: r.status, Method: r.method, Path: r.path, Time: r.ts})
		if len(c.errors) > maxErrorSamplesPerIP {
			c.errors = c.errors[len(c.errors)-maxErrorSamplesPerIP:]
		}
	}
}

// dropBefore forgets everything older than cutoff, to the precision of one slot.
func (c *ipCounter) dropBefore(cutoff time.Time) {
	oldest := bucketSlot(cutoff)
	for slot := range c.buckets {
		if slot < oldest {
			delete(c.buckets, slot)
		}
	}
	c.errors = slices.DeleteFunc(c.errors, func(e ErrorSample) bool { return e.Time.Before(cutoff) })
}

func (c *ipCounter) window() *trafficBucket {
	total := newTrafficBucket()
	for _, b := range c.buckets {
		total.merge(b)
	}
	return total
}

func bucketSlot(t time.Time) int64 { return t.Unix() / int64(bucketSize/time.Second) }

// TrafficAnalyzer reads the full Traefik access log to build IP traffic statistics
// over a sliding retention window (default: last 1 hour). Safe for concurrent use.
type TrafficAnalyzer struct {
	path     string
	log      *follower // only used by poll
	interval time.Duration

	mu     sync.RWMutex
	counts map[string]*ipCounter

	forgotten map[string]time.Time // IP → requests up to this moment do not count

	onCycle    func([]domain.IPDayTraffic)
	wasBlocked func(ip string, at time.Time) bool
}

// NewTrafficAnalyzer returns an analyzer for the JSON access log at path.
func NewTrafficAnalyzer(path string, interval time.Duration) *TrafficAnalyzer {
	return &TrafficAnalyzer{
		path:      path,
		log:       &follower{path: path},
		interval:  interval,
		counts:    make(map[string]*ipCounter),
		forgotten: make(map[string]time.Time),
	}
}

// WithCycleListener registers fn to receive this cycle's new requests aggregated per (UTC day, IP).
func (a *TrafficAnalyzer) WithCycleListener(fn func([]domain.IPDayTraffic)) *TrafficAnalyzer {
	a.onCycle = fn
	return a
}

// WithBlockedCheck registers fn to tell whether the Shield was blocking an IP at a given
// moment. The refusals of the Janus gate are then left out of the statistics: they say
// nothing about the IP and would keep extending its own block.
func (a *TrafficAnalyzer) WithBlockedCheck(fn func(ip string, at time.Time) bool) *TrafficAnalyzer {
	a.wasBlocked = fn
	return a
}

// Forget restarts the statistics of ip, ignoring its requests up to at. Used when a block
// ends, so that the traffic already punished does not cause a new block.
func (a *TrafficAnalyzer) Forget(ip string, at time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.counts, ip)
	a.forgotten[ip] = at
}

// isGateRefusal reports whether r was refused for being on the blocklist, by the Janus gate
// or by the block router. The latter may go on for a while after the block ends.
func (a *TrafficAnalyzer) isGateRefusal(r parsedRequest) bool {
	return domain.IsBlockRouter(r.router) || a.wasBlocked != nil && r.noService && r.status == http.StatusForbidden && a.wasBlocked(r.ip, r.ts)
}

// Run starts the polling loop. Blocks until ctx is cancelled.
func (a *TrafficAnalyzer) Run(ctx context.Context) {
	slog.Info("traffic analyzer started", "path", a.path, "interval", a.interval)
	defer a.log.close()
	a.poll()
	tk := time.NewTicker(a.interval)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			slog.Info("traffic analyzer stopped")
			return
		case <-tk.C:
			a.poll()
			a.purgeOld()
		}
	}
}

// TopIPs returns the n most active IPs in the retention window, sorted by total hits.
func (a *TrafficAnalyzer) TopIPs(n int) []IPStats {
	a.mu.RLock()
	defer a.mu.RUnlock()

	stats := make([]IPStats, 0, len(a.counts))
	for ip, c := range a.counts {
		stats = append(stats, statsFromCounter(ip, c))
	}
	sort.Slice(stats, func(i, j int) bool {
		return stats[i].Total > stats[j].Total
	})
	if len(stats) > n {
		stats = stats[:n]
	}
	return stats
}

// StatsForIP returns the aggregated stats for a single IP, if tracked.
func (a *TrafficAnalyzer) StatsForIP(ip string) (IPStats, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	c, ok := a.counts[ip]
	if !ok {
		return IPStats{}, false
	}
	return statsFromCounter(ip, c), true
}

func statsFromCounter(ip string, c *ipCounter) IPStats {
	w := c.window()
	er := 0.0
	if w.total > 0 {
		er = float64(w.count4xx+w.count5xx) / float64(w.total)
	}
	topRouter, maxH := "", 0
	for r, h := range w.routers {
		if h > maxH {
			maxH = h
			topRouter = r
		}
	}
	return IPStats{
		IP:            ip,
		Total:         w.total,
		Count2xx:      w.count2xx,
		Count4xx:      w.count4xx,
		Count5xx:      w.count5xx,
		ErrorRate:     er,
		TopRouter:     topRouter,
		TopPaths:      topNStringMap(w.paths, 3),
		TopStatuses:   topNIntMap(w.statuses, 3),
		TopUserAgents: topNStringMap(w.userAgents, 2),
		LastSeen:      c.lastSeen,
	}
}

func topNStringMap(m map[string]int, n int) []KVCount {
	if len(m) == 0 {
		return nil
	}
	out := make([]KVCount, 0, len(m))
	for k, v := range m {
		out = append(out, KVCount{Key: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func topNIntMap(m map[int]int, n int) []IntCount {
	if len(m) == 0 {
		return nil
	}
	out := make([]IntCount, 0, len(m))
	for k, v := range m {
		out = append(out, IntCount{Code: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// UniqueIPCount returns the number of distinct IPs tracked in the retention window.
func (a *TrafficAnalyzer) UniqueIPCount() int {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return len(a.counts)
}

// RecentErrors returns up to n recent 4xx/5xx samples for ip, newest last.
// Returns nil if no error data is available for this IP.
func (a *TrafficAnalyzer) RecentErrors(ip string, n int) ([]ErrorSample, int, int) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	c := a.counts[ip]
	if c == nil {
		return nil, 0, 0
	}
	samples := c.errors
	if len(samples) > n {
		samples = samples[len(samples)-n:]
	}
	out := make([]ErrorSample, len(samples))
	copy(out, samples)
	w := c.window()
	return out, w.count4xx, w.count5xx
}

func (a *TrafficAnalyzer) poll() {
	var updates []parsedRequest
	err := a.log.readNew(func(line []byte) {
		var e analyzerEntry
		if json.Unmarshal(line, &e) != nil {
			return
		}
		ip := extractIP(e.ClientAddr)
		if ip == "" {
			return
		}
		if domain.IsTrapRouter(e.RouterName) {
			return // its answers are always fine and would hide the errors of an attacker
		}
		ts := parseTime(e.StartUTC, e.Time)
		router, _ := domain.OriginalRouter(e.RouterName)
		status := e.DownstreamStatus
		refusedOn, botRefused := domain.AIBotRouterOf(e.RouterName)
		if botRefused {
			// A bot that insists is not attacking: its 403 is neither an error nor evidence.
			router, status = refusedOn, 0
		}
		bot, _ := domain.DetectAIBot(e.UserAgent) // before the clip, which can hide the name
		updates = append(updates, parsedRequest{
			ip: ip, status: status, botRefused: botRefused,
			method: clip(e.RequestMethod, maxMethodLen), path: clip(e.RequestPath, maxPathLen),
			router: router, ua: clip(e.UserAgent, domain.MaxUserAgentLen), aiBot: bot.Name,
			ts: ts, noService: e.ServiceName == "",
		})
	})
	if os.IsNotExist(err) {
		slog.Debug("traffic analyzer: access log not found — configure Traefik --accesslog.filepath and share the volume", "path", a.path)
	} else if err != nil {
		slog.Warn("traffic analyzer: read", "err", err)
	}
	if len(updates) == 0 {
		return
	}

	// Checked before taking the lock: the Shield calls Forget and has a lock of its own.
	counted := make([]parsedRequest, 0, len(updates))
	for _, u := range updates {
		if !u.botRefused && !a.isGateRefusal(u) {
			counted = append(counted, u)
		}
	}

	cutoff := time.Now().UTC().Add(-retentionPeriod)
	a.mu.Lock()
	for _, u := range counted {
		if u.ts.Before(cutoff) || !u.ts.After(a.forgotten[u.ip]) {
			continue
		}
		c := a.counts[u.ip]
		if c == nil {
			c = &ipCounter{buckets: make(map[int64]*trafficBucket)}
			a.counts[u.ip] = c
		}
		c.add(u)
	}
	a.mu.Unlock()

	// Called outside the lock so a slow listener never blocks readers.
	if a.onCycle != nil {
		a.onCycle(aggregateByIPDay(updates))
	}
}

// aggregateByIPDay groups requests by (UTC day, IP). The day comes from each
// request's own timestamp so requests near midnight land on the right day.
func aggregateByIPDay(reqs []parsedRequest) []domain.IPDayTraffic {
	type key struct {
		day time.Time
		ip  string
	}
	index := make(map[key]int)
	var out []domain.IPDayTraffic
	for _, r := range reqs {
		k := key{domain.DayOf(r.ts), r.ip}
		i, ok := index[k]
		if !ok {
			i = len(out)
			index[k] = i
			out = append(out, domain.IPDayTraffic{Day: k.day, IP: r.ip})
		}
		out[i].Add(r.status, r.router, r.path, r.ua, r.ts)
		if r.aiBot != "" {
			out[i].AddAIBot(domain.AIBotHit{Bot: r.aiBot, Router: r.router, Refused: r.botRefused})
		}
	}
	return out
}

func (a *TrafficAnalyzer) purgeOld() {
	cutoff := time.Now().UTC().Add(-retentionPeriod)
	a.mu.Lock()
	defer a.mu.Unlock()
	for ip, c := range a.counts {
		if c.lastSeen.Before(cutoff) {
			delete(a.counts, ip)
			continue
		}
		c.dropBefore(cutoff)
	}
	for ip, at := range a.forgotten {
		if at.Before(cutoff) {
			delete(a.forgotten, ip)
		}
	}
	if len(a.counts) > analyzerMaxTrackedIPs {
		type ipAge struct {
			ip   string
			last time.Time
		}
		ages := make([]ipAge, 0, len(a.counts))
		for ip, c := range a.counts {
			ages = append(ages, ipAge{ip, c.lastSeen})
		}
		sort.Slice(ages, func(i, j int) bool { return ages[i].last.Before(ages[j].last) })
		excess := len(a.counts) - analyzerMaxTrackedIPs
		for i := 0; i < excess; i++ {
			delete(a.counts, ages[i].ip)
		}
		slog.Info("traffic analyzer: capped tracked IPs", "evicted", excess, "tracked", len(a.counts))
	}
}
