package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/janus-project/janus/domain"
	"github.com/janus-project/janus/internal/app"
	"github.com/janus-project/janus/internal/infrastructure/aibots"
	"github.com/janus-project/janus/internal/infrastructure/firewall"
	"github.com/janus-project/janus/internal/infrastructure/geoip"
	"github.com/janus-project/janus/internal/infrastructure/llm"
	janusLogs "github.com/janus-project/janus/internal/infrastructure/logs"
	"github.com/janus-project/janus/internal/infrastructure/netinfo"
	"github.com/janus-project/janus/internal/infrastructure/storage"
	"github.com/janus-project/janus/internal/infrastructure/telegram"
	traefikinfra "github.com/janus-project/janus/internal/infrastructure/traefik"
	"github.com/janus-project/janus/internal/pulse"
	"github.com/janus-project/janus/internal/security"
	janusWeb "github.com/janus-project/janus/internal/web"
	"github.com/janus-project/janus/internal/web/api"
	"github.com/janus-project/janus/internal/web/auth"
	"github.com/janus-project/janus/internal/web/trap"
	"rsc.io/qr"
)

// config holds all runtime configuration sourced from environment variables.
type config struct {
	TraefikURL          string
	Port                string
	AlertThreshold      float64
	VLLMEnabled         bool
	VLLMURL             string
	VLLMModel           string
	VLLMAPIKey          string
	VLLMMaxTokens       int
	TrapPort            string
	AIAuditInterval     time.Duration
	ReviewInterval      time.Duration
	JanusEnv            string
	KnownMiddlewares    string
	AITracePath         string
	HistoryPath         string
	TelegramToken       string
	TelegramChatID      string
	TelegramAPIURL      string
	DailyDigestAt       string
	SpikeAlerts         bool
	SpikeFactor         float64
	SpikeMinRequests    int
	ThreatSeverityMin   int
	PoliciesPath        string
	DBPath              string
	AccessRetentionDays int
	ShieldPath          string
	BlockEntryPoints    []string // Traefik entrypoints where blocked IPs are refused
	ShieldStatePath     string
	JanusInternalURL    string
	AutoBlockMin        int
	AccessLogPath       string
	GeoIPPath           string
	GeoIPASNPath        string
	WhitelistPath       string
	AdminPasswordHash   string
	TOTPSecret          string
	TOTPPath            string
	APIToken            string
	AutoWhitelistOwnIP  bool

	IntelAutoBlock         bool
	IntelAutoBlockMinErr   float64       // 0.0-1.0; minimum error rate to auto-block
	IntelAutoBlockMax      int           // max IPs to auto-block per analysis run; 0 = unlimited
	IntelAutoBlockMinHits  int           // minimum hit count before auto-block considers an IP
	IntelAutoBlockASNAllow []uint        // ASN numbers never to auto-block (CDNs etc.)
	IntelInterval          time.Duration // 0 = manual-only; >0 enables periodic scheduler
	BlockBaseMin           int           // first auto-block duration (minutes)
	BlockStepMin           int           // extra minutes added per repeat offense in same 24h
	BlockMaxMin            int           // hard cap on a single auto-block duration
}

// siteRulesFile is written next to the Shield file, in the directory Traefik watches.
const siteRulesFile = "janus-sites.yaml"

// defaultAccessRetentionDays is how many days of daily per-IP access rows are kept.
const defaultAccessRetentionDays = 90

// defaultASNAllowlist holds well-known CDN, anti-DDoS, and search-engine ASNs
// that should never be auto-blocked even if the LLM mislabels them HOSTILE.
// Conservative — we do NOT include general cloud providers (AWS EC2, GCP, Azure)
// since attackers commonly rent there. CDN-only ASNs are inherently shared by
// many tenants and almost always represent legitimate edge traffic.
var defaultASNAllowlist = []uint{
	13335, // Cloudflare
	16625, // Akamai
	20940, // Akamai
	21342, // Akamai
	30675, // Akamai
	32787, // Akamai
	15169, // Google (also covers GoogleBot)
	54113, // Fastly
	8068,  // Microsoft (covers bingbot edge)
	13414, // Twitter / X (link previews)
	32934, // Meta / Facebook (link previews + crawlers)
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "hash-password" {
		runHashPassword()
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "totp-setup" {
		runTOTPSetup()
		return
	}
	cfg := loadConfig()

	slog.Info("Janus starting",
		"port", cfg.Port,
		"traefik_url", cfg.TraefikURL,
		"ai_enabled", cfg.VLLMEnabled,
		"env", cfg.JanusEnv,
		"telegram_enabled", cfg.TelegramToken != "",
	)

	client := traefikinfra.NewClient(cfg.TraefikURL)
	auditor := security.NewAuditor()

	policies, err := app.LoadPolicies(cfg.PoliciesPath)
	if err != nil {
		log.Fatalf("load policies: %v", err)
	}

	// ── History / persistence (SQLite preferred, JSON fallback) ─────────────
	var historyRepo storage.Store
	var richRepo storage.RichStore
	var sqliteRepo *storage.SQLiteRepository
	if cfg.DBPath != "" {
		r, err := storage.NewSQLiteRepository(cfg.DBPath)
		if err != nil {
			log.Fatalf("open SQLite database: %v", err)
		}
		historyRepo = r
		richRepo = r
		sqliteRepo = r
	} else if cfg.HistoryPath != "" {
		historyRepo = storage.NewRepository(cfg.HistoryPath)
	}

	// ── Trusted-IP whitelist (shield immunity source) ─────────────────────
	whitelist := app.NewWhitelistService(cfg.WhitelistPath)

	// ── Shield ────────────────────────────────────────────────────────────
	shield := firewall.NewShieldService(cfg.ShieldPath, cfg.ShieldStatePath, cfg.JanusInternalURL).
		WithImmunity(whitelist.Contains).
		WithBlockConfig(firewall.BlockConfig{
			BaseMin: cfg.BlockBaseMin,
			StepMin: cfg.BlockStepMin,
			MaxMin:  cfg.BlockMaxMin,
		}).
		WithBlockEntryPoints(cfg.BlockEntryPoints)
	// An IP that is trusted while blocked must be let in at once.
	whitelist.WithChangeListener(shield.SyncTraefikFile)

	// ── Site options (need SQLite) ────────────────────────────────────────
	var sites *app.SiteService
	if sqliteRepo != nil && cfg.ShieldPath != "" {
		sites = app.NewSiteService(client, sqliteRepo, filepath.Join(filepath.Dir(cfg.ShieldPath), siteRulesFile))
	}

	// ── Trap for AI agents: served on a port of its own ───────────────────
	var traps *app.TrapService
	if sites != nil {
		if url, err := trapURL(cfg.JanusInternalURL, cfg.TrapPort); err != nil {
			slog.Error("the trap is off", "err", err)
		} else {
			sites.WithTrap(url)
			traps = app.NewTrapService(sqliteRepo, sqliteRepo, cfg.AccessRetentionDays)
		}
	}

	// ── Self-heal: re-trust our own public IP on every (re)start ─────────
	// Fixes lockouts caused by a dynamic ISP IP changing between restarts —
	// restarting the container is enough to recover admin access.
	if cfg.AutoWhitelistOwnIP {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		ip, err := netinfo.DiscoverPublicIP(ctx, 5*time.Second)
		cancel()
		if err != nil {
			slog.Warn("auto-whitelist-own-ip: could not discover public IP", "err", err)
		} else {
			if err := shield.AddAdminIP(ip); err != nil {
				slog.Warn("auto-whitelist-own-ip: failed to add to admin whitelist", "ip", ip, "err", err)
			}
			if err := whitelist.Add(ip); err != nil {
				slog.Warn("auto-whitelist-own-ip: failed to add to trusted whitelist", "ip", ip, "err", err)
			}
			slog.Info("auto-whitelist-own-ip: trusted own public IP", "ip", ip)
		}
	}

	// ── Shared Telegram notifier (used by both AI worker and intel service) ──
	var notifier *telegram.Notifier
	if cfg.TelegramToken != "" {
		notifier = telegram.NewNotifier(cfg.TelegramToken, cfg.TelegramChatID).WithBaseURL(cfg.TelegramAPIURL)
	}

	if traps != nil && notifier != nil {
		traps.WithNotifier(notifier)
	}

	pulseMonitor := pulse.NewMonitor(cfg.AlertThreshold)

	// ── Optional AI worker + consult service ─────────────────────────────
	var (
		aiWorker   *app.AIAuditWorker
		consultSvc *app.ConsultService
		llmClient  *llm.Client
	)
	if cfg.VLLMEnabled {
		known := app.ParseKnownMiddlewares(cfg.KnownMiddlewares)
		llmClient = llm.NewClient(cfg.VLLMURL, cfg.VLLMModel, cfg.VLLMAPIKey).WithMaxTokens(cfg.VLLMMaxTokens)
		analyst := llm.NewAnalyst(llmClient, cfg.JanusEnv, known).
			WithProtectedIPs(whitelist.List)
		aiWorker = app.NewAIAuditWorker(
			client, auditor, analyst,
			pulseMonitor, cfg.AIAuditInterval, cfg.AITracePath,
		)
		if historyRepo != nil {
			aiWorker.WithStorage(historyRepo)
			consultSvc = app.NewConsultService(llmClient, historyRepo)
		}
		if notifier != nil {
			aiWorker.WithNotifier(notifier, cfg.ThreatSeverityMin)
		}
		aiWorker.WithShield(shield, cfg.AutoBlockMin).WithSites(sites)
	}

	// ── GeoIP ────────────────────────────────────────────────────────────
	geoReader, err := geoip.NewReader(cfg.GeoIPPath)
	if err != nil {
		slog.Warn("GeoIP database unavailable", "path", cfg.GeoIPPath, "err", err)
		geoReader, _ = geoip.NewReader("")
	}
	defer geoReader.Close()

	asnReader, err := geoip.NewASNReader(cfg.GeoIPASNPath)
	if err != nil {
		slog.Warn("GeoIP ASN database unavailable", "path", cfg.GeoIPASNPath, "err", err)
		asnReader, _ = geoip.NewASNReader("")
	}
	defer asnReader.Close()

	// ── Access log ───────────────────────────────────────────────────────
	var (
		logTailer       *janusLogs.AccessLogTailer
		trafficAnalyzer *janusLogs.TrafficAnalyzer
	)
	if cfg.AccessLogPath != "" {
		logTailer = janusLogs.NewAccessLogTailer(cfg.AccessLogPath, 5*time.Second)
		trafficAnalyzer = janusLogs.NewTrafficAnalyzer(cfg.AccessLogPath, 60*time.Second).
			WithBlockedCheck(shield.WasBlockedAt)
		shield.WithEventListener(func(e domain.ShieldEvent) {
			if e.Action == domain.ShieldActionUnblock {
				trafficAnalyzer.Forget(e.IP, e.At)
			}
		})
	}

	// The AI audit may only accuse IPs that the access log shows misbehaving, under the
	// same evidence gates as the threat-intel auto-block.
	if aiWorker != nil && trafficAnalyzer != nil {
		rule := domain.SuspectRule{MinHits: cfg.IntelAutoBlockMinHits, MinErrorRate: cfg.IntelAutoBlockMinErr}
		aiWorker.WithSuspects(app.SuspectSource(trafficAnalyzer, rule, func(ip string) bool {
			return domain.IsInternalIP(ip) || domain.IsCloudflareIP(ip) || whitelist.Contains(ip) || shield.IsBlocked(ip) || slices.Contains(cfg.IntelAutoBlockASNAllow, asnReader.Lookup(ip).ASN)
		}))
	}

	// ── Daily per-IP access summary (needs SQLite + access log) ─────────
	var accessRecorder *app.AccessSummaryRecorder
	var aiBots *app.AIBotService
	if sqliteRepo != nil {
		aiBots = app.NewAIBotService(sqliteRepo, aibots.NewRanges().Check)
	}
	if trafficAnalyzer != nil && sqliteRepo != nil {
		accessRecorder = app.NewAccessSummaryRecorder(sqliteRepo, app.NewGeoLocator(geoReader, asnReader), cfg.AccessRetentionDays).
			WithClassifierInputs(whitelist.Contains, shield.IsBlocked)
		trafficAnalyzer.WithCycleListener(func(batch []domain.IPDayTraffic) {
			accessRecorder.Record(batch)
			aiBots.Record(batch)
		})
		// Shield events are purged with the daily summary, so they are only stored when it runs.
		shield.WithEventListener(app.NewShieldEventRecorder(sqliteRepo))
	} else {
		slog.Info("daily IP access summary disabled (needs JANUS_DB_PATH and JANUS_ACCESS_LOG_PATH)")
	}

	// The access list, map and IP sheet only read stored rows, so they do not need the access log.
	var accessQuery *app.AccessQueryService
	var accessMap *app.AccessMapService
	var ipHistory *app.IPHistoryService
	if sqliteRepo != nil {
		accessQuery = app.NewAccessQueryService(sqliteRepo, shield.IsBlocked).WithAIBots(aiBots)
		accessMap = app.NewAccessMapService(sqliteRepo)
		ipHistory = app.NewIPHistoryService(sqliteRepo, sqliteRepo, shield.IsBlocked, whitelist.Contains)
	}
	dailyDigest := newDailyDigest(cfg, sqliteRepo, notifier)
	spikeAlerts := newSpikeAlerts(cfg, sqliteRepo, accessRecorder != nil, notifier)
	if spikeAlerts != nil {
		accessRecorder.WithHourlyTraffic(sqliteRepo)
	}

	// Attach IP enricher to the AI worker so auto-block alerts carry geo + traffic context.
	if aiWorker != nil {
		aiWorker.WithIPEnricher(func(ip string) app.IPContext {
			ctx := app.IPContext{}
			meta := geoReader.Lookup(ip)
			ctx.CountryCode = meta.CountryCode
			ctx.CountryName = meta.CountryName
			ctx.City = meta.City
			if trafficAnalyzer != nil {
				if s, ok := trafficAnalyzer.StatsForIP(ip); ok {
					ctx.TopRouter = s.TopRouter
					ctx.Hits = s.Total
					ctx.Count4xx = s.Count4xx
					ctx.Count5xx = s.Count5xx
					ctx.ErrorRate = s.ErrorRate
				}
			}
			return ctx
		})
	}

	// ── Auto-block alert enrichment (geo + traffic) ─────────────────────
	if aiWorker != nil {
		aiWorker.WithIPEnricher(func(ip string) app.IPContext {
			ctx := app.IPContext{}
			meta := geoReader.Lookup(ip)
			ctx.CountryCode = meta.CountryCode
			ctx.CountryName = meta.CountryName
			ctx.City = meta.City
			if trafficAnalyzer != nil {
				if s, ok := trafficAnalyzer.StatsForIP(ip); ok {
					ctx.Hits = s.Total
					ctx.Count4xx = s.Count4xx
					ctx.Count5xx = s.Count5xx
					ctx.ErrorRate = s.ErrorRate
					ctx.TopRouter = s.TopRouter
				}
			}
			return ctx
		})
	}

	// ── Ban review worker (requires AI + tailer) ─────────────────────────
	var reviewWorker *app.BanReviewWorker
	if llmClient != nil && logTailer != nil {
		reviewWorker = app.NewBanReviewWorker(shield, logTailer, llmClient, cfg.ReviewInterval)
	}

	// ── Block expiry worker — releases auto-blocks when their duration elapses ──
	expiryWorker := app.NewBlockExpiryWorker(shield, time.Minute)
	if notifier != nil {
		expiryWorker.WithNotifier(notifier)
	}

	// ── Threat intelligence ──────────────────────────────────────────────
	var intelSvc *app.ThreatIntelService
	if llmClient != nil && trafficAnalyzer != nil {
		intelSvc = app.NewThreatIntelService(trafficAnalyzer, geoReader, llmClient).
			WithWhitelist(whitelist).
			WithASN(asnReader).
			WithShield(shield, cfg.IntelAutoBlock, cfg.IntelAutoBlockMinErr, cfg.IntelAutoBlockMax).
			WithMinHits(cfg.IntelAutoBlockMinHits).
			WithASNAllowlist(cfg.IntelAutoBlockASNAllow).
			WithInterval(cfg.IntelInterval)
		if notifier != nil {
			intelSvc.WithNotifier(notifier)
		}
		if accessRecorder != nil {
			intelSvc.WithVerdictListener(accessRecorder.RecordAIVerdicts)
		}
		if cfg.IntelAutoBlock {
			slog.Info("Intel auto-block enabled", "min_error_rate", cfg.IntelAutoBlockMinErr)
		}
	}

	// ── HTTP server ───────────────────────────────────────────────────────
	sub, err := fs.Sub(janusWeb.StaticFS, "static")
	if err != nil {
		log.Fatalf("embed sub-FS: %v", err)
	}

	// ── Auth guard (dashboard login) ────────────────────────────────────
	guard := auth.NewGuard(cfg.AdminPasswordHash, cfg.APIToken).
		WithTrustedProxy(netinfo.HostMatcher(cfg.TraefikURL, 2*time.Second))
	if cfg.TOTPSecret != "" {
		if err := guard.RequireTOTP(cfg.TOTPSecret); err != nil {
			slog.Error("JANUS_TOTP_SECRET is not valid, dashboard logins are refused until it is fixed", "err", err)
		}
	} else if err := guard.UseTOTPFile(cfg.TOTPPath); err != nil {
		slog.Error("the authenticator key file is not usable, dashboard logins are refused until it is fixed or removed", "path", cfg.TOTPPath, "err", err)
	}
	if guard.PasswordMissing() {
		slog.Error("an authenticator key is set without JANUS_ADMIN_PASSWORD_HASH, dashboard logins are refused until it is set")
	}
	if !guard.Enabled() {
		slog.Warn("dashboard authentication is DISABLED — set JANUS_ADMIN_PASSWORD_HASH to protect the UI before exposing it to the internet")
	} else {
		slog.Info("dashboard authentication enabled", "api_token_set", cfg.APIToken != "")
	}

	srvAPI := &api.Server{
		Client:          client,
		Auditor:         auditor,
		Shield:          shield,
		Whitelist:       whitelist,
		AIWorker:        aiWorker,
		ReviewWorker:    reviewWorker,
		ConsultSvc:      consultSvc,
		IntelSvc:        intelSvc,
		AccessQuery:     accessQuery,
		AccessMap:       accessMap,
		IPHistory:       ipHistory,
		SpikeAlerts:     spikeAlerts,
		AIBots:          aiBots,
		Sites:           sites,
		Traps:           traps,
		LogTailer:       logTailer,
		TrafficAnalyzer: trafficAnalyzer,
		HistoryRepo:     historyRepo,
		RichRepo:        richRepo,
		Policies:        policies,
		StaticFS:        sub,
		Guard:           guard,
		Notifier:        notifier,
		Pulse:           pulseMonitor,
		AIEnabled:       cfg.VLLMEnabled,
	}

	// ── Root context bound to SIGINT/SIGTERM ──────────────────────────────
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var wg sync.WaitGroup
	startWorker := func(name string, run func(context.Context)) {
		if run == nil {
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			run(ctx)
			slog.Info("worker stopped", "name", name)
		}()
	}

	startWorker("pulse", func(ctx context.Context) { pulseMonitor.Run(ctx, client.FetchMetrics) })
	if aiWorker != nil {
		startWorker("ai-audit", aiWorker.Run)
	}
	if logTailer != nil {
		startWorker("log-tailer", logTailer.Run)
	}
	if trafficAnalyzer != nil {
		startWorker("traffic-analyzer", trafficAnalyzer.Run)
	}
	if accessRecorder != nil {
		startWorker("access-summary-purge", accessRecorder.Run)
		startWorker("ai-bots", aiBots.Run)
	}
	if reviewWorker != nil {
		startWorker("ban-review", reviewWorker.Run)
	}
	if intelSvc != nil {
		startWorker("threat-intel", intelSvc.Run)
	}
	startWorker("block-expiry", expiryWorker.Run)
	if sites != nil {
		startWorker("site-rules", sites.Run)
	}
	if dailyDigest != nil {
		startWorker("daily-digest", dailyDigest.Run)
	}
	if spikeAlerts != nil {
		startWorker("spike-alerts", spikeAlerts.Run)
	}

	var trapSrv *http.Server
	if traps != nil {
		startWorker("trap-purge", traps.Run)
		trapSrv = trap.NewServer(":"+cfg.TrapPort, trap.Handler{Service: traps, IsTraefik: netinfo.HostMatcher(cfg.TraefikURL, 2*time.Second)})
		go func() {
			if err := trapSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				slog.Error("the trap is off", "err", err)
			}
		}()
	}

	addr := ":" + cfg.Port
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srvAPI.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	serverErr := make(chan error, 1)
	go func() {
		slog.Info("Janus ready", "addr", addr)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErr <- err
		}
		close(serverErr)
	}()

	select {
	case <-ctx.Done():
		slog.Info("shutdown signal received")
	case err := <-serverErr:
		if err != nil {
			log.Fatalf("server: %v", err)
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		slog.Warn("HTTP server shutdown", "err", err)
	}
	if trapSrv != nil {
		if err := trapSrv.Shutdown(shutdownCtx); err != nil {
			slog.Warn("trap server shutdown", "err", err)
		}
	}

	wg.Wait()
	slog.Info("Janus stopped cleanly")
}

// ── Config ────────────────────────────────────────────────────────────────

// trapURL is where Traefik finds the trap: the same host as Janus, on the port of the trap.
func trapURL(internalURL, port string) (string, error) {
	u, err := url.Parse(internalURL)
	if err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("JANUS_INTERNAL_URL %q has no host", internalURL)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("JANUS_TRAP_PORT %q is not a port", port)
	}
	return "http://" + net.JoinHostPort(u.Hostname(), port), nil
}

// blockEntryPoints parses JANUS_BLOCK_ENTRYPOINTS; "off" leaves the blocking to janus-gate.
func blockEntryPoints(value string) []string {
	var names []string
	for _, name := range strings.Split(value, ",") {
		if name = strings.TrimSpace(name); name != "" && name != "off" {
			names = append(names, name)
		}
	}
	return names
}

func loadConfig() config {
	cfg := config{
		TraefikURL:             getEnv("TRAEFIK_API_URL", "http://traefik:8080"),
		Port:                   getEnv("JANUS_PORT", "9090"),
		TrapPort:               getEnv("JANUS_TRAP_PORT", "9091"),
		AlertThreshold:         0.10,
		VLLMURL:                getEnv("VLLM_API_URL", ""),
		VLLMModel:              getEnv("VLLM_MODEL", "qwen2.5-7b-instruct"),
		VLLMAPIKey:             getEnv("VLLM_API_KEY", ""),
		VLLMMaxTokens:          llm.DefaultMaxTokens,
		AIAuditInterval:        8 * time.Minute,
		ReviewInterval:         30 * time.Minute,
		JanusEnv:               getEnv("JANUS_ENV", "production"),
		KnownMiddlewares:       getEnv("JANUS_KNOWN_MIDDLEWARES", ""),
		AITracePath:            getEnv("JANUS_AI_TRACE_PATH", "/logs/ai_audit_trace.json"),
		HistoryPath:            getEnv("JANUS_HISTORY_PATH", "/logs/audit_history.json"),
		TelegramToken:          getEnv("TELEGRAM_BOT_TOKEN", ""),
		TelegramChatID:         getEnv("TELEGRAM_CHAT_ID", ""),
		TelegramAPIURL:         getEnv("TELEGRAM_API_URL", ""),
		DailyDigestAt:          getEnv("JANUS_DAILY_DIGEST_AT", ""),
		SpikeAlerts:            getEnvBool("JANUS_SPIKE_ALERTS", true),
		SpikeFactor:            domain.DefaultSpikeFactor,
		SpikeMinRequests:       domain.DefaultSpikeMinRequests,
		ThreatSeverityMin:      8,
		AutoBlockMin:           10,
		PoliciesPath:           getEnv("JANUS_POLICIES_PATH", "/configs/policies.json"),
		DBPath:                 getEnv("JANUS_DB_PATH", "/app/data/janus.db"),
		AccessRetentionDays:    defaultAccessRetentionDays,
		ShieldPath:             getEnv("JANUS_SHIELD_PATH", "/rules/janus-middleware.yaml"),
		BlockEntryPoints:       blockEntryPoints(getEnv("JANUS_BLOCK_ENTRYPOINTS", "websecure")),
		ShieldStatePath:        getEnv("JANUS_SHIELD_STATE_PATH", "/app/data/shield_state.json"),
		JanusInternalURL:       getEnv("JANUS_INTERNAL_URL", "http://janus:9090"),
		AccessLogPath:          getEnv("JANUS_ACCESS_LOG_PATH", "/logs/access.log"),
		GeoIPPath:              getEnv("JANUS_GEOIP_DB_PATH", "/app/data/GeoLite2-City.mmdb"),
		GeoIPASNPath:           getEnv("JANUS_GEOIP_ASN_DB_PATH", "/app/data/GeoLite2-ASN.mmdb"),
		WhitelistPath:          getEnv("JANUS_WHITELIST_PATH", "/app/data/whitelist.json"),
		AdminPasswordHash:      getEnv("JANUS_ADMIN_PASSWORD_HASH", ""),
		TOTPSecret:             strings.TrimSpace(getEnv("JANUS_TOTP_SECRET", "")),
		TOTPPath:               getEnv("JANUS_TOTP_PATH", "/app/data/totp_secret"),
		APIToken:               getEnv("JANUS_API_TOKEN", ""),
		AutoWhitelistOwnIP:     getEnvBool("JANUS_AUTO_WHITELIST_OWN_IP", false),
		IntelAutoBlockMinErr:   0.8, // bumped from 0.5 — the LLM's real attackers showed >0.9 error rates
		IntelAutoBlockMax:      3,
		IntelAutoBlockMinHits:  20,
		IntelAutoBlockASNAllow: append([]uint(nil), defaultASNAllowlist...),
		BlockBaseMin:           30,
		BlockStepMin:           30,
		BlockMaxMin:            24 * 60,
	}
	if v := os.Getenv("VLLM_MAX_TOKENS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 256 && n <= 131072 {
			cfg.VLLMMaxTokens = n
		} else {
			slog.Warn("invalid VLLM_MAX_TOKENS, using default", "value", v, "default", llm.DefaultMaxTokens)
		}
	}
	if v := os.Getenv("JANUS_ACCESS_RETENTION_DAYS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.AccessRetentionDays = n
		} else {
			slog.Warn("invalid JANUS_ACCESS_RETENTION_DAYS, using default", "value", v, "default", defaultAccessRetentionDays)
		}
	}
	if v := os.Getenv("JANUS_SPIKE_FACTOR"); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f >= 1 && !math.IsNaN(f) && !math.IsInf(f, 0) {
			cfg.SpikeFactor = f
		} else {
			slog.Warn("invalid JANUS_SPIKE_FACTOR, using default", "value", v, "default", domain.DefaultSpikeFactor)
		}
	}
	if v := os.Getenv("JANUS_SPIKE_MIN_REQUESTS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 {
			cfg.SpikeMinRequests = n
		} else {
			slog.Warn("invalid JANUS_SPIKE_MIN_REQUESTS, using default", "value", v, "default", domain.DefaultSpikeMinRequests)
		}
	}
	if v := os.Getenv("JANUS_BLOCK_BASE_MIN"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.BlockBaseMin = n
		}
	}
	if v := os.Getenv("JANUS_BLOCK_STEP_MIN"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			cfg.BlockStepMin = n
		}
	}
	if v := os.Getenv("JANUS_BLOCK_MAX_MIN"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.BlockMaxMin = n
		}
	}
	if v := strings.ToLower(os.Getenv("JANUS_INTEL_AUTOBLOCK")); v == "true" || v == "1" || v == "yes" {
		cfg.IntelAutoBlock = true
	}
	if v := os.Getenv("JANUS_INTEL_AUTOBLOCK_MIN_ERROR_RATE"); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f >= 0 && f <= 1 {
			cfg.IntelAutoBlockMinErr = f
		}
	}
	if v := os.Getenv("JANUS_INTEL_AUTOBLOCK_MAX_PER_RUN"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 100 {
			cfg.IntelAutoBlockMax = n
		}
	}
	if secs, ok := intervalEnv("JANUS_THREAT_INTERVAL", "JANUS_INTEL_INTERVAL", 60); ok {
		cfg.IntelInterval = secs
	}
	if v := os.Getenv("JANUS_INTEL_AUTOBLOCK_MIN_HITS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			cfg.IntelAutoBlockMinHits = n
		}
	}
	// Additive: appends to defaultASNAllowlist rather than replacing it.
	if v := os.Getenv("JANUS_INTEL_AUTOBLOCK_ASN_ALLOWLIST"); v != "" {
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if n, err := strconv.ParseUint(part, 10, 32); err == nil {
				cfg.IntelAutoBlockASNAllow = append(cfg.IntelAutoBlockASNAllow, uint(n))
			}
		}
	}
	if v := os.Getenv("JANUS_AUTO_BLOCK_MIN"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 10 {
			cfg.AutoBlockMin = n
		}
	}
	if v := os.Getenv("JANUS_ALERT_THRESHOLD"); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 && f <= 1 {
			cfg.AlertThreshold = f
		}
	}
	if secs, ok := intervalEnv("JANUS_AUDITORIA_INTERVAL", "JANUS_AI_INTERVAL", 10); ok {
		cfg.AIAuditInterval = secs
	}
	if secs, ok := intervalEnv("JANUS_BANREVIEW_INTERVAL", "", 60); ok {
		cfg.ReviewInterval = secs
	}
	if v := os.Getenv("TELEGRAM_SEVERITY_THRESHOLD"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 10 {
			cfg.ThreatSeverityMin = n
		}
	}
	cfg.VLLMEnabled = cfg.VLLMURL != ""
	return cfg
}

// intervalEnv le um intervalo em segundos, aceitando o nome antigo enquanto a
// migracao nao estiver feita em todos os sitios.
//
// Renomear uma variavel de ambiente falha em silencio: se o nome novo nao
// estiver definido, o valor cai para o default e ninguem da por nada ate
// reparar, semanas depois, que o agendador corre com outra cadencia. Daqui o
// aviso explicito no log em vez de uma substituicao muda.
func intervalEnv(name, deprecated string, minSecs int) (time.Duration, bool) {
	read := func(k string) (time.Duration, bool) {
		v := os.Getenv(k)
		if v == "" {
			return 0, false
		}
		secs, err := strconv.Atoi(v)
		if err != nil || secs < minSecs {
			slog.Warn("intervalo ignorado: valor invalido ou abaixo do minimo",
				"var", k, "valor", v, "minimo_segundos", minSecs)
			return 0, false
		}
		return time.Duration(secs) * time.Second, true
	}

	if d, ok := read(name); ok {
		return d, true
	}
	if deprecated != "" {
		if d, ok := read(deprecated); ok {
			slog.Warn("variavel de ambiente antiga ainda em uso -- renomeia-a",
				"antiga", deprecated, "nova", name)
			return d, true
		}
	}
	return 0, false
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// newDailyDigest returns the daily Telegram digest service, or nil (with a log line saying
// why) when it is not configured or something it needs is missing.
func newDailyDigest(cfg config, repo *storage.SQLiteRepository, notifier *telegram.Notifier) *app.DailyDigestService {
	if cfg.DailyDigestAt == "" {
		slog.Info("daily Telegram digest disabled (set JANUS_DAILY_DIGEST_AT=HH:MM, UTC)")
		return nil
	}
	schedule, ok := domain.ParseDailyDigestSchedule(cfg.DailyDigestAt)
	if !ok {
		slog.Warn("invalid JANUS_DAILY_DIGEST_AT, daily digest disabled", "value", cfg.DailyDigestAt)
		return nil
	}
	if repo == nil {
		slog.Info("daily Telegram digest disabled (needs JANUS_DB_PATH)")
		return nil
	}
	if notifier == nil || !notifier.Enabled() {
		slog.Info("daily Telegram digest disabled (needs TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID)")
		return nil
	}
	slog.Info("daily Telegram digest enabled", "at_utc", cfg.DailyDigestAt)
	return app.NewDailyDigestService(repo, repo, notifier, schedule)
}

// newSpikeAlerts returns the traffic spike alert service, or nil (with a log line saying why)
// when it is turned off or the daily access summary that feeds it does not run.
func newSpikeAlerts(cfg config, repo *storage.SQLiteRepository, recorderOn bool, notifier *telegram.Notifier) *app.SpikeAlertService {
	if !cfg.SpikeAlerts {
		slog.Info("traffic spike alerts disabled (JANUS_SPIKE_ALERTS=false)")
		return nil
	}
	if !recorderOn {
		slog.Info("traffic spike alerts disabled (needs JANUS_DB_PATH and JANUS_ACCESS_LOG_PATH)")
		return nil
	}
	rule := domain.SpikeRule{Factor: cfg.SpikeFactor, MinRequests: cfg.SpikeMinRequests}
	svc := app.NewSpikeAlertService(repo, repo, rule)
	telegramOn := notifier != nil && notifier.Enabled()
	// Never pass a nil *Notifier: as a SpikeSender interface it would not be nil.
	if telegramOn {
		svc.WithSender(notifier)
	}
	slog.Info("traffic spike alerts enabled", "factor", cfg.SpikeFactor, "min_requests", cfg.SpikeMinRequests, "telegram", telegramOn)
	return svc
}

func getEnvBool(key string, fallback bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if v == "" {
		return fallback
	}
	return v == "true" || v == "1" || v == "yes"
}

// runHashPassword reads a password from stdin and prints a PHC argon2id hash.
// Usage: janus hash-password   (then type or pipe the password)
func runHashPassword() {
	fmt.Fprint(os.Stderr, "Enter password (input may be visible): ")
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil {
		log.Fatalf("read password: %v", err)
	}
	pw := strings.TrimRight(line, "\r\n")
	if pw == "" {
		log.Fatal("password cannot be empty")
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		log.Fatalf("hash: %v", err)
	}
	fmt.Println(hash)
	fmt.Fprintln(os.Stderr, "\nExport this as JANUS_ADMIN_PASSWORD_HASH (single quotes to preserve $ signs).")
}

// runTOTPSetup prints a new secret for the second login step, with its QR code.
// It changes nothing: the step starts when the secret is in JANUS_TOTP_SECRET.
func runTOTPSetup() {
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		log.Fatalf("totp secret: %v", err)
	}
	code, err := qr.Encode(auth.TOTPURL(secret), qr.L)
	if err != nil {
		log.Fatalf("qr code: %v", err)
	}
	fmt.Fprintln(os.Stderr, "Scan this with the authenticator app, or type the key below into it:")
	printQR(os.Stderr, code)
	fmt.Fprintln(os.Stderr, "Then put this line in .env and recreate the container:")
	fmt.Println("JANUS_TOTP_SECRET=" + secret)
}

// printQR draws code with two rows per line of text, black on white in any terminal theme.
func printQR(w io.Writer, code *qr.Code) {
	const margin = 4 // blank modules the QR standard asks for on each side
	blocks := map[[2]bool]string{{false, false}: " ", {true, false}: "▀", {false, true}: "▄", {true, true}: "█"}
	for y := -margin; y < code.Size+margin; y += 2 {
		var line strings.Builder
		for x := -margin; x < code.Size+margin; x++ {
			line.WriteString(blocks[[2]bool{code.Black(x, y), code.Black(x, y+1)}])
		}
		fmt.Fprintf(w, "\x1b[30;107m%s\x1b[0m\n", line.String())
	}
}
