# Changelog

All notable changes to Janus are documented here.  
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).  
Janus uses [Semantic Versioning](https://semver.org/).

---

## [1.8.0] — 2026-12-27

### Added

- Block the AI bots that say who they are, per site and by purpose: training, search or requests of users. Off by default. Traefik refuses them, so it goes on while Janus is down, and they can still read `robots.txt`. The Access tab shows how many requests were blocked, and these do not count as errors of the IP

---

## [1.7.0] — 2026-12-27

### Added

- The Access tab shows and filters the AI bots that say who they are, with their purpose (training, search or a request of a user), the routes they visit and how many requests they make. When the company publishes the addresses of its bot, Janus checks whether the visitor is genuine

---

## [1.6.0] — 2026-12-27

### Added

- Trap for AI agents, turned on per site: a false page with an instruction that a plain scanner does not follow. The Access tab shows who did and how long it took, and Telegram gets one alert per IP and day. Nobody is blocked

### Fixed

- When the AI server refuses a request, the message now includes its explanation, such as a question and reply that do not fit in the context of the model
- An executive summary cut short at the token limit looked complete; it now says so
- With a high `VLLM_MAX_TOKENS`, Janus could wait hours for an AI server that hangs. It now waits 15 minutes at most

---

## [1.5.2] — 2026-12-27

### Added

- `VLLM_MAX_TOKENS` sets how much the AI may write in one reply (default 4096)

### Fixed

- With many routes the AI analysis could be cut short and lost. The AI is now asked for shorter answers, detailing at most the 10 worst routes
- When the AI reply cannot be used, the message says whether it was cut short or empty
- After a failed AI analysis the dashboard could keep showing the failure until the configuration or the alerts changed. It is now tried again in the next cycle

---

## [1.5.1] — 2026-12-27

### Changed

- The options of a route without a fixed domain explain that this is not an error and that they apply only to that route, and show its rule

### Fixed

- `JANUS_TOTP_PATH` in `.env` had no effect, because `docker-compose.yml` did not pass it to the container
- A slow request to turn the authenticator code on or off could hold up logins

---

## [1.5.0] — 2026-12-27

### Added

- The authenticator code is turned on and off in the dashboard ("🔐 Login code"), with the QR code as an image. `JANUS_TOTP_SECRET` still works and takes precedence
- The options of a site warn about other routes that may serve it without them (`HostRegexp()`, or no domain)
- The dashboard warns when it has no password

### Fixed

- Cloudflare addresses could be blocked automatically without the GeoLite2-ASN database, shutting out visitors. Its ranges are now built in, and blocking one by hand asks for confirmation
- With an authenticator key but no password hash the dashboard was open; now nobody can sign in until the hash is set
- The README did not say that a login added to a site while Janus is down does not count until it is back, how to remove Janus, or that visitors behind Cloudflare share the request limit

---

## [1.4.0] — 2026-12-27

### Added

- Optional second login step with the code of an authenticator app, such as Bitwarden Authenticator: `janus totp-setup` gives the QR code and `JANUS_TOTP_SECRET` turns it on

### Changed

- README rewritten, with the Traefik setup Janus needs and every setting, and a new infographic

### Fixed

- `VERSION` was empty in 1.3.0

---

## [1.3.0] — 2026-12-26

### Added

- Options for each site in the dashboard: type of login, request limit and allowed IPs. Traefik enforces them, with no change to the compose file of the site. Needs SQLite and the Traefik file provider on a directory
- Traefik refuses the blocked IPs on every HTTPS site by itself, so blocks and sites keep working while Janus is down. `janus-gate` still works and is no longer needed on HTTPS
- `JANUS_BLOCK_ENTRYPOINTS` sets where that happens (default `websecure`, `off` to disable)

### Changed

- Sites with their own login, or public on purpose, no longer lose points for having no authentication middleware
- Copy Fix never suggests an IP allowlist, which could shut visitors out, and marks the basicAuth label as an example

---

## [1.2.3] — 2026-12-26

### Fixed

- Requests logged around an access log rotation were lost, up to a minute of them
- The README gave two ways of writing the password hash that break it when used together

---

## [1.2.2] — 2026-12-26

### Added

- `JANUS_BIND` sets the host address the port is published on

### Fixed

- Blocks were lost if Janus died while saving them; state files are now replaced in one step
- Blocking by hand an IP that had a temporary automatic block left it temporary; it now becomes permanent
- Automatic blocks refuse private and internal addresses, such as the Docker gateway. They can still be blocked by hand
- IPv6 addresses written in another form did not match their block or whitelist entry

### Security

- Simultaneous logins got past the 5 attempt limit and could exhaust the memory, taking down Janus and the sites behind `janus-gate`. Login bodies had no size limit
- `.env.example` did not mention `JANUS_ADMIN_PASSWORD_HASH`, without which the dashboard is open

---

## [1.2.1] — 2026-12-26

### Fixed

- The AI audit did not analyse an attacker again when they returned after a block
- The Pulse Monitor used Traefik's totals since it started; it now shows the last 5 minutes, for services with at least 20 requests in that period
- An access log line read while Traefik was still writing it was lost
- The README pointed to a repository that is not this one

### Security

- One request with a very long URL made Janus skip the rest of the access log lines read with it. Long URLs are now read, and cut to 2 KB in memory

---

## [1.2.0] — 2026-12-25

### Added

- **Access tab**: every IP that reached the server, with country, operator, classification, filters and 90 days of history
- World map of malicious accesses, and a sheet per IP with its daily history and Shield events
- Daily Telegram digest (`JANUS_DAILY_DIGEST_AT`) and traffic spike alerts (`JANUS_SPIKE_ALERTS`, `JANUS_SPIKE_FACTOR`, `JANUS_SPIKE_MIN_REQUESTS`)
- `JANUS_ACCESS_RETENTION_DAYS` and `TELEGRAM_API_URL` env vars

### Changed

- AI ban review only advises: manual blocks are permanent until a person lifts them
- The AI audit auto-block works without Telegram, and only for IPs that the access log shows misbehaving

### Fixed

- Security score ignored middlewares, because `/api/rawdata` has no `type` field; it now also opens `chain` middlewares. `janus-gate` does not count as authentication
- The "last hour" statistics of an IP kept older requests while the IP stayed active
- Requests refused by `janus-gate` counted as errors of the blocked IP and could extend its own block. When a block ends, the statistics of the IP restart
- The AI audit was skipped when a new attacker appeared but the affected services were the same
- Telegram announced auto-blocks of IPs that were already blocked
- "Copy Fix" did nothing, and its text dropped the middlewares the router already had
- Documentation and dashboard named a middleware (`janus-shield`) and a file (`blocklist.yaml`) that do not exist

### Security

- Login throttle could be bypassed by changing `X-Forwarded-For`; the header is only trusted when it comes from Traefik
- A blocked IP could pass `/auth` by prepending a forged `X-Forwarded-For` entry

---

## [1.0.0] — 2026-04-20

### Added — Stage 10: Dashboard Authentication (1.0 milestone)

- `internal/web/auth/` — new package for single-admin session authentication
  - `password.go` — argon2id PHC hash/verify (`golang.org/x/crypto/argon2`)
  - `session.go` — in-memory `SessionStore` with 8 h sliding TTL
  - `guard.go` — `Guard.Middleware` protecting every non-public route; `POST /api/login`, `POST /api/logout`, `GET /api/auth/status`; bearer-token fallback; per-IP login-attempt throttle (5 / 15 min)
  - `password_test.go` — hash round-trip, distinct salts, malformed-input rejection
- `internal/web/static/login.html` — dark-theme login page matching dashboard styling
- `janus hash-password` subcommand — generates a PHC argon2id hash from stdin
- Sign-out button in the dashboard header (hidden when auth is disabled)
- `JANUS_ADMIN_PASSWORD_HASH` env var — when unset, dashboard is unauthenticated and a startup WARN is logged
- `JANUS_API_TOKEN` env var — optional bearer token for scripted access (`Authorization: Bearer …`)

### Changed

- Route registration split into public (`/auth`, `/login.html`, `/api/login`, `/api/logout`, `/api/auth/status`) and protected (everything else) sub-muxes; protected sub-mux wrapped in `Guard.Middleware`
- Unauthenticated HTML requests redirect to `/login.html`; unauthenticated API requests get `401 JSON`
- Session cookie: `HttpOnly`, `SameSite=Strict`, `Secure` auto-set when the request arrives over HTTPS (direct TLS or `X-Forwarded-Proto: https`)
- README documents the Docker Compose `$$` escaping gotcha for the argon2id hash (every `$` must be doubled when passed through a compose file or `.env`)

### Security

- Passwords never stored in plaintext — only PHC argon2id hashes in environment
- Constant-time comparison for both password verification and bearer-token matching
- Failed logins logged with originating IP; throttled to resist brute force

---

## [0.9.0] — 2026-04-20

### Added — Stage 9: DDD Refactor & Test Coverage

- `internal/web/api/` — new HTTP adapter package isolating every handler from `main.go`
  - `dto.go` — all JSON response types (`StatusResponse`, `OverviewDTO`, `RouterAuditDTO`, `AIInsightsDTO`, …); JSON tags live here so `domain/` stays pure
  - `converters.go` — domain → DTO mappers (Anti-Corruption Layer)
  - `server.go` — `Server` struct holding all collaborators; `Handler()` registers every route including `/auth`, `/api/status`, `/api/v1/history`, `/api/v1/trend`, `/api/v1/shield/*`, `/api/v1/intel/*`, `/api/v1/ai/*`
- Unit tests for pure-logic packages: `internal/pulse/monitor_test.go`, `internal/security/auditor_test.go`, `internal/app/policy_test.go`, `internal/infrastructure/firewall/shield_test.go`
- **Shield tab — Trusted IPs management**: inline add/remove UI (formerly split between Shield read-only pills and Intelligence management)

### Changed

- Graceful shutdown via `signal.NotifyContext(SIGINT, SIGTERM)` + `sync.WaitGroup` + `http.Server.Shutdown` with a 10 s deadline; every worker exits cleanly on Ctrl-C
- `cmd/janus/main.go` shrank from ~994 lines to ~300 lines — now pure wiring (config, dependency construction, worker/server lifecycle)
- Trusted IPs management relocated from Intelligence tab to Shield tab so all IP controls (Trusted, Blocked, Admin Allowlist) live in one place
- Block-IP flow warns when the target is already trusted and links to the Trusted IPs section

### Fixed

- `Shield.IsBlocked` now checks immunity **before** the blocklist, preventing lockout when an already-blocked IP is later added to the trusted list
- `FetchMetrics` uses `io.ReadAll` instead of a manual byte-buffer loop
- `storage.SQLiteRepository` now logs `rows.Scan` errors via `slog.Warn` instead of swallowing them
- Removed dead `fireDriftAlerts`; `app/review.go` verdict "C" label clarified to `INCONCLUSIVE`

---

## [0.8.0] — 2026-04-20

### Added — Stage 8: Threat Intelligence & Geo-Reporting

- `internal/infrastructure/geoip/reader.go` — MaxMind GeoLite2-City `.mmdb` wrapper; graceful no-op when database is absent
- `internal/infrastructure/logs/analyzer.go` — `TrafficAnalyzer`: polls the Traefik access log every 60 s, aggregates all HTTP requests per IP (2xx / 4xx / 5xx counts, error rate, top router) over a sliding 1-hour retention window; `TopIPs(n)` and `UniqueIPCount()`
- `internal/infrastructure/llm/intel_prompt.go` — `IntelSystemPrompt`: structured JSON schema asking the LLM to classify every IP (HOSTILE / SUSPICIOUS / LEGITIMATE / UNKNOWN), identify hostile clusters, summarise attacker nations, and write a 3-paragraph executive threat assessment
- `internal/app/intel.go` — `ThreatIntelService` orchestrating geo-enriched traffic profiles → LLM → `ThreatIntelReport`; `AnalyzeAsync()` (no-op if already running); `MarkdownReport()` with Unicode country-flag emojis
- `GET /api/v1/intel` — returns the latest `ThreatIntelReport` as JSON
- `POST /api/v1/intel/analyze` — triggers a background threat intelligence analysis cycle
- `GET /api/v1/intel/report` — downloads the full AI-written Markdown threat report
- **Intelligence tab**: IP table (country, city, hits, error %, router, AI verdict), hostile cluster cards, attacker-nations table, Run Analysis and Download Report buttons
- `JANUS_GEOIP_DB_PATH` env var (default `/app/data/GeoLite2-City.mmdb`)

### Fixed

- Unblock and aggressivity block buttons were silently broken: `JSON.stringify(ip)` embedded double-quoted strings inside double-quoted HTML `onclick` attributes, preventing the JS from executing. Fixed with single-quoted `esc()` arguments.

---

## [0.7.0] — 2026-04-20

### Added — Stage 7.1: AI-Driven "Watch & Forgive"

- `internal/infrastructure/logs/tailer.go` — `AccessLogTailer`: polls Traefik's JSON access log every 5 s; records HTTP 403 hits per IP in a bounded ring buffer (1 000 hits / IP); handles log rotation; `BucketHits()` for 6 × 5-min sparklines
- `internal/infrastructure/llm/review_prompt.go` — `ReviewSystemPrompt` instructing the LLM to decide A (extend) / B (unblock) / C (maintain)
- `internal/app/review.go` — `BanReviewWorker`: 30-min ticker reviews all blocked IPs; auto-calls `shield.UnblockIP()` on verdict B; stores verdicts in memory for Shield tab display
- `GET /api/v1/shield` extended to return per-IP sparkline buckets, hit count, AI verdict, label, reasoning, and review timestamp
- Shield tab enriched with SVG sparklines, PERSISTENT ATTACKER / COOLING DOWN badges, and AI reasoning text
- `JANUS_ACCESS_LOG_PATH` env var (default `/logs/access.log`)

---

## [0.6.0] — 2026-04-20

### Added — Stage 7: Active Defense (The Shield)

- `internal/infrastructure/firewall/shield.go` — `ShieldService`: manages `JANUS_SHIELD_PATH` YAML; `BlockIP`, `UnblockIP`, `ListBlocked`; pure-Go line-level YAML parser; Traefik-compatible `ipAllowList` / `excludedIPs` output
- Auto Fail2Ban: `AggressivityAlert` gains `SuspectedIP`; AI prompt requests `suspected_ip`; `fireThreatAlerts()` blocks when severity ≥ `JANUS_AUTO_BLOCK_MIN` and a suspected IP is present; fires IP_BANNED Telegram alert
- `POST /api/v1/shield/block` and `POST /api/v1/shield/unblock` endpoints
- **Shield tab**: blocked IP list with Unblock buttons, manual block form, Traefik wiring hint
- Bot-scan aggressivity alerts show "🚫 Block {ip}" / "🚫 Block Last Attacker" buttons
- `JANUS_SHIELD_PATH` (default `/rules/blocklist.yaml`) and `JANUS_AUTO_BLOCK_MIN` (default `10`) env vars

---

## [0.5.0] — 2026-04-20

### Added — Stage 6: Persistent Memory (SQLite)

- `internal/infrastructure/storage/sqlite.go` — `SQLiteRepository` using `modernc.org/sqlite` (pure Go, no CGo); tables `audits` and `router_results`; auto-migration on startup
- `storage.RichStore` interface with `GetSecurityTrend(days int)`
- `GET /api/v1/trend?days=N` endpoint (SQLite only; defaults to 30 days)
- `ConsultService` now accepts `storage.Store` interface — works with both SQLite and JSON backends
- `JANUS_DB_PATH` env var (default `/app/data/janus.db`); falls back to JSON file when unset

---

## [0.4.0] — 2026-04-20

### Added — Stage 5: Security Advisor & Policy Enforcement

- `domain/policy.go`, `internal/app/policy.go`, `configs/policies.json` — `LoadPolicies()` reads a JSON file; `CheckPolicies()` applies glob-pattern matching; default policies embedded in binary (admin, API, public, dashboard, monitoring)
- `internal/app/drift.go` — `DetectDrift()` compares consecutive `AuditReport`s; produces `DriftAlert` entries shown as an orange banner and triggering a Telegram alert
- `GET /api/v1/ai/consult` — sends full audit history to the LLM for a 3-paragraph executive summary
- **Policies tab**: policy definitions, per-router compliance status, inline "Ask Janus-AI" consult button
- `JANUS_POLICIES_PATH` env var (default `/configs/policies.json`)

---

## [0.3.0] — 2026-04-20

### Added — Stage 4: Automated Remediation & Alerts

- `internal/app/remediation.go` — `FormatDockerLabels()` generates copy-pasteable Traefik label blocks from AI remediation strings or heuristic issue codes
- `internal/infrastructure/telegram/notifier.go` — fires Telegram alerts on bot_scan + severity ≥ threshold
- `internal/infrastructure/storage/repository.go` — JSON-file audit history (last 100 entries); `GET /api/v1/history` endpoint
- "📋 Copy Fix" button on every router card
- Intelligence History section: sparkline bar chart + sortable 20-entry audit table
- `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `TELEGRAM_SEVERITY_THRESHOLD` env vars

---

## [0.2.0] — 2026-04-20

### Added — Stages 2 & 3: Infrastructure, AI Integration, Deep-Context Auditor

- `internal/infrastructure/traefik` — typed HTTP client; Anti-Corruption Layer mapping Traefik DTOs → domain entities
- `internal/infrastructure/llm` — vLLM OpenAI-compatible client; chain-of-thought system prompt with per-router attack surface + remediation, severity 0–10, architectural drift analysis
- `internal/infrastructure/llm/analyst.go` — maps LLM response to `domain.AIInsights`; returns `Fallback: true` on error
- `internal/app/worker.go` — `AIAuditWorker`: 60-second background ticker; JSONL audit trace at `JANUS_AI_TRACE_PATH`
- `internal/app/context.go` — `ParseKnownMiddlewares()`; full Traefik rawdata context builder
- `internal/app/trace.go` — JSONL trace writer with token counts and severity
- `GET /api/v1/ai-insights` endpoint
- Dashboard AI section: summary, chain-of-thought block, correlations, shadow APIs, traffic classification, per-router deep-analysis cards
- DDD domain layer: `domain/analyst.go`, `domain/policy.go`; `Auditor` interface; `RouterInsight`, `AIInsights`, `DriftAlert` types
- `VLLM_API_URL`, `VLLM_MODEL`, `VLLM_API_KEY`, `JANUS_ENV`, `JANUS_KNOWN_MIDDLEWARES`, `JANUS_AI_TRACE_PATH` env vars

---

## [0.1.0] — 2026-04-19

### Added — Stage 1: Foundation

- `internal/traefik/client.go` — typed HTTP client for Traefik's `/api/rawdata`, `/api/overview`, `/metrics`, and `/ping` endpoints
- `internal/security/scorer.go` — Security Scorer: per-router analysis flagging missing TLS, auth, rate-limit, and IP-allowlist middlewares; overall 0–100 score
- `internal/pulse/monitor.go` — Pulse Monitor: zero-dependency Prometheus text parser; alerts on services exceeding a configurable 4xx+5xx error-rate threshold
- `cmd/janus/main.go` — single-binary HTTP server; `/api/status` JSON endpoint; `//go:embed` SPA
- `internal/web/static/index.html` — dark-mode Tailwind dashboard with score ring gauge, router red-flag cards, and Pulse error-rate bars; 30-second auto-refresh
- `Dockerfile` — multi-stage build producing a `scratch`-based image (~6 MB)
- `docker-compose.yml` — joins existing `proxy-network` external network
- `.env` / `.env.example` — full environment variable documentation; Portainer-friendly
