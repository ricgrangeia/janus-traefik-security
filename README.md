# Janus — Traefik Security Bridge

> **Version:** 1.3.0 · **License:** MIT · **Stack:** Go 1.25 · Docker · Tailwind CSS

Janus is a lightweight Go sidecar that runs alongside Traefik and bridges the gap between **DevOps** (who configures the proxy) and **Developers** (who need to understand what is exposed and how). It surfaces security gaps, detects active attacks, blocks hostile IPs, and delivers AI-powered threat intelligence — all from a single embedded dashboard.

---

## Architecture

![Janus Architecture](docs/infographic.svg)

Janus sits inside the same Docker network as Traefik (`proxy-network`) and polls Traefik's internal REST API. Live traffic does not pass through it: Janus writes the blocked IPs and the rules of each site to files that Traefik watches, and Traefik enforces them even while Janus is down. The exception is the older `janus-gate` middleware: routers that use it depend on Janus being up (see [Shield Setup](#shield-setup-traefik-integration)).

---

## Feature Overview

| # | Stage | Feature |
| --- | --- | --- |
| 1 | Foundation | Security Scorer, Pulse Monitor, embedded SPA |
| 2–3 | AI Integration | vLLM / Qwen threat analysis, chain-of-thought, per-router attack surface |
| 4 | Remediation | Copy-Fix snippets, Telegram alerts, audit history |
| 5 | Policy Engine | Custom middleware policies, configuration drift detection, AI consult |
| 6 | SQLite Memory | Persistent audit history, 30-day score trend |
| 7 | Active Defense | IP blocklist (Shield), auto Fail2Ban, manual block/unblock |
| 7.1 | Prison Guard | Post-ban 403 log monitoring, AI advice on manual blocks (never lifts them) |
| 8 | Threat Intel | GeoIP enrichment, Top-20 heavy-hitter analysis, hostile cluster detection |
| 9 | DDD Refactor | HTTP API extracted into `internal/web/api/`, graceful shutdown, unit tests |
| 10 | Dashboard Auth | argon2id single-admin login, sessions, bearer token, login throttle |

---

## Dashboard Tabs

### Dashboard
- Security Score ring gauge (0–100, color-coded)
- Router red-flag cards sorted worst-first, each with issues, policy violations, AI reasoning, and a "📋 Copy Fix" button
- "⚙ Options" on each site: type of login, request limit and allowed IPs (see [Site Options](#site-options))
- Pulse Monitor: error rate per service over the last 5 minutes (from 20 requests up)
- Janus-AI section: executive summary, chain-of-thought, shadow APIs, bot-scan alerts with "🚫 Block" buttons
- Configuration drift orange banner
- Intelligence History: sparkline + sortable audit table

### Policies
- Policy definitions (pattern → required middlewares)
- Compliant / Non-Compliant status per router
- "Ask Janus-AI" button for a 3-paragraph executive security summary over the last 100 audits

### Shield

- **Trusted IPs** — inline add/remove; immune from blocking and never flagged as hostile
- Live blocked-IP list with SVG sparklines (30-min activity), PERSISTENT ATTACKER / COOLING DOWN AI verdict badges
- Unblock button per IP
- Manual IP block form (warns if target is already trusted)
- Admin allowlist management
- Traefik wiring instructions

### Access
- Every IP seen in the period (today, 7, 30 or 90 days), with filters by country and verdict, sortable columns, paging and a Block button per IP
- World map of the HOSTILE / SUSPICIOUS IPs of the period: countries coloured by number of malicious IPs, points on the busiest cities; clicking a country filters the list
- Clicking an IP opens its sheet: requests and classification per day over the last 90 days, top 5 paths and user agents, Shield blocks and unblocks, and Block/Unblock/Trust buttons. Shield events are only stored from this version on
- Daily Telegram digest (`JANUS_DAILY_DIGEST_AT`): total IPs and requests, HOSTILE / SUSPICIOUS counts, top 5 countries and top 5 malicious IPs of the previous UTC day, with the same numbers the Access tab shows for that day, plus the IPs the Shield blocked that day (from the Shield history, so only since the IP sheet exists and only with the access log)
- Traffic spike alert (`JANUS_SPIKE_ALERTS`, on by default): every minute, the requests of each country and operator (ASN) in the current UTC hour are compared with the average of the same hour on the 7 previous days. A spike is shown at the top of the Access tab and sent via Telegram if it is configured; the same country or operator is not alerted again for 1 hour, even after a restart. In the first 7 days, or for a new country or operator, the average is low and mostly the minimum applies. Needs GeoIP: IPs of unknown origin are not counted

### Intelligence
- Top-20 most active IPs: country, city, hit count, error %, top router, AI verdict (HOSTILE / SUSPICIOUS / LEGITIMATE / UNKNOWN)
- Hostile cluster cards (description, target pattern, member IPs)
- Attacker nations table with threat level
- "🔍 Run Analysis" button (triggers async LLM cycle)
- "⬇ Download Report" — full AI-written Markdown threat assessment

---

## Quick Start

### Prerequisites

- Docker + Docker Compose
- An existing Traefik container attached to a Docker network named `proxy-network`

### Run

```bash
# 1. Clone
git clone https://github.com/ricgrangeia/janus-traefik-security.git
cd janus-traefik-security

# 2. Copy and review environment config
cp .env.example .env

# 3. Start
docker compose up --build -d

# 4. Open the dashboard
open http://localhost:9090
```

---

## Environment Variables

### Core

| Variable | Default | Description |
| --- | --- | --- |
| `TRAEFIK_API_URL` | `http://traefik:8080` | Base URL of Traefik's API |
| `JANUS_PORT` | `9090` | Port Janus listens on |
| `JANUS_ENV` | `production` | Environment label sent to the AI |
| `JANUS_ALERT_THRESHOLD` | `0.10` | Pulse alert threshold (0.0–1.0) |
| `JANUS_POLICIES_PATH` | `/configs/policies.json` | Custom security policies file |
| `JANUS_KNOWN_MIDDLEWARES` | *(empty)* | Comma-separated list of trusted middleware names |

### AI (vLLM)

| Variable | Default | Description |
| --- | --- | --- |
| `VLLM_API_URL` | *(empty)* | vLLM base URL — AI features disabled when unset |
| `VLLM_MODEL` | `qwen2.5-7b-instruct` | Model name to request |
| `VLLM_API_KEY` | *(empty)* | API key (if required) |
| `JANUS_AUDITORIA_INTERVAL` | `480` | AI audit interval in seconds (was `JANUS_AI_INTERVAL`) |
| `JANUS_THREAT_INTERVAL` | `0` | Threat intel interval in seconds, 0 = manual only (was `JANUS_INTEL_INTERVAL`) |
| `JANUS_BANREVIEW_INTERVAL` | `1800` | Ban review interval in seconds |
| `JANUS_AI_TRACE_PATH` | `/logs/ai_audit_trace.json` | JSONL trace file path |

### Persistence

| Variable | Default | Description |
| --- | --- | --- |
| `JANUS_DB_PATH` | `/app/data/janus.db` | SQLite database path (empty = JSON fallback) |
| `JANUS_ACCESS_RETENTION_DAYS` | `90` | Days of daily per-IP access summary kept in SQLite (needs `JANUS_DB_PATH` and `JANUS_ACCESS_LOG_PATH`) |
| `JANUS_HISTORY_PATH` | `/logs/audit_history.json` | JSON history path (legacy fallback) |

### Shield (Active Defense)

| Variable | Default | Description |
| --- | --- | --- |
| `JANUS_SHIELD_PATH` | `/rules/janus-middleware.yaml` | Traefik dynamic-config file with the blocked IPs and the `janus-gate` middleware. The rules of the sites go to `janus-sites.yaml` in the same directory |
| `JANUS_BLOCK_ENTRYPOINTS` | `websecure` | Comma-separated HTTPS entrypoints where Traefik refuses the blocked IPs; `off` leaves it to `janus-gate` |
| `JANUS_AUTO_BLOCK_MIN` | `10` | Min AI severity (1–10) to trigger auto-block. Only IPs that the access log shows misbehaving can be blocked (same `JANUS_INTEL_AUTOBLOCK_MIN_HITS` / `_MIN_ERROR_RATE` gates); works without Telegram |
| `JANUS_ACCESS_LOG_PATH` | `/logs/access.log` | Traefik JSON access log path |
| `JANUS_AUTO_WHITELIST_OWN_IP` | `false` | On every (re)start, auto-detect Janus's own public IP and add it to the admin whitelist + trusted whitelist. See [Self-Heal](#self-heal-recovering-from-a-dynamic-ip) below |

### Threat Intelligence

| Variable | Default | Description |
| --- | --- | --- |
| `JANUS_GEOIP_DB_PATH` | `/app/data/GeoLite2-City.mmdb` | MaxMind GeoLite2-City database path (optional) |
| `JANUS_GEOIP_ASN_DB_PATH` | `/app/data/GeoLite2-ASN.mmdb` | MaxMind GeoLite2-ASN database path (optional but recommended — feeds the LLM the operating organisation, e.g. "Amazon", "Hetzner", which dramatically reduces false HOSTILE labels on monitoring/crawler traffic) |

### Authentication

| Variable | Default | Description |
| --- | --- | --- |
| `JANUS_ADMIN_PASSWORD_HASH` | *(empty)* | argon2id PHC hash — when unset, the dashboard is **unauthenticated**. Generate with `janus hash-password`. |
| `JANUS_BIND` | `0.0.0.0` | Host address the port is published on. Use `127.0.0.1` unless you open `host:9090` from another machine |
| `JANUS_API_TOKEN` | *(empty)* | Optional bearer token for scripted access (`Authorization: Bearer …`) |

Generate a hash:

```bash
docker compose run --rm janus hash-password
# type the password and paste the output into .env, between single quotes:
# JANUS_ADMIN_PASSWORD_HASH='...'
```

Sessions are in-memory (restart = re-login), `HttpOnly` + `SameSite=Strict` cookies, `Secure` flag auto-set when served over HTTPS. Login throttle: 5 attempts / 15 min per IP, and 2 password checks at a time. `X-Forwarded-For` is only trusted when the request comes from the host in `TRAEFIK_API_URL`.

> ⚠ **The hash contains `$`, which Docker Compose expands.** Pasted as it is, parts of it disappear and every login fails with "invalid credentials". Use the form for the place where you put it, **never both together**:
>
> - In the `.env` file, single quotes and the hash untouched:
>   ```env
>   JANUS_ADMIN_PASSWORD_HASH='$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>'
>   ```
> - Directly in `docker-compose.yml`, no quotes and every `$` doubled:
>   ```yaml
>   JANUS_ADMIN_PASSWORD_HASH: $$argon2id$$v=19$$m=65536,t=3,p=4$$<salt>$$<hash>
>   ```
>
> Verify with:
>
> ```bash
> docker inspect <janus-container> --format '{{range .Config.Env}}{{println .}}{{end}}' | grep JANUS_ADMIN
> ```
>
> You should see single `$` signs matching the generator output. If you use **Portainer's "Environment variables" panel** (key/value inputs, not the stack YAML), paste the raw hash as-is — that UI stores the literal value and no doubling is needed.

### Alerts

| Variable | Default | Description |
| --- | --- | --- |
| `TELEGRAM_BOT_TOKEN` | *(empty)* | Telegram bot token (alerts disabled when unset) |
| `TELEGRAM_CHAT_ID` | *(empty)* | Target Telegram chat ID |
| `TELEGRAM_SEVERITY_THRESHOLD` | `8` | Min severity to trigger a Telegram alert |
| `JANUS_DAILY_DIGEST_AT` | *(empty)* | UTC time `HH:MM` to send the previous day's digest via Telegram; empty = disabled. Needs `JANUS_DB_PATH` and Telegram. If Janus starts after that time without having sent yesterday's digest, it sends it at startup; the same day is never sent twice. UTC matches Portugal in winter and is 1 h behind in summer |
| `JANUS_SPIKE_ALERTS` | `true` | Traffic spike alerts: a spike is when the requests of a country or operator in the current UTC hour are ≥ `JANUS_SPIKE_MIN_REQUESTS` and > `JANUS_SPIKE_FACTOR` × the average of the same hour on the 7 previous days. Needs `JANUS_DB_PATH`, `JANUS_ACCESS_LOG_PATH` and GeoIP; Telegram is optional. `false` = disabled |
| `JANUS_SPIKE_FACTOR` | `5` | How many times the usual traffic counts as a spike (≥ 1) |
| `JANUS_SPIKE_MIN_REQUESTS` | `200` | Minimum requests in the hour before a spike is alerted (≥ 1) |
| `TELEGRAM_API_URL` | `https://api.telegram.org` | Bot API server (proxy or tests) |

> **Portainer:** set these directly in the stack's "Environment variables" panel. No `.env` file needed.

---

## API Reference

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/status` | Full security audit snapshot |
| `GET` | `/api/v1/ai-insights` | Latest AI analysis JSON |
| `GET` | `/api/v1/ai/consult` | On-demand executive AI summary |
| `GET` | `/api/v1/history` | Audit history (last 100 entries) |
| `GET` | `/api/v1/trend?days=N` | Score trend (SQLite, default 30 days) |
| `GET` | `/api/v1/shield` | Blocked IPs + activity sparklines + AI verdicts |
| `POST` | `/api/v1/shield/block` | Block an IP — body: `{"ip":"x.x.x.x"}` |
| `POST` | `/api/v1/shield/unblock` | Unblock an IP — body: `{"ip":"x.x.x.x"}` |
| `GET` | `/api/v1/site?router=NAME` | Options of the site of a router, and whether Traefik is applying them |
| `PUT` | `/api/v1/site` | Replace them — body: `{"router":"app@docker","login":"app","rate_limit":"relaxed","allowed_ips":[]}`; `login` = `app`/`traefik`/`public`/empty, `rate_limit` = `normal`/`relaxed`/empty |
| `GET` | `/api/v1/intel` | Latest threat intelligence report JSON |
| `POST` | `/api/v1/intel/analyze` | Trigger background intel analysis |
| `GET` | `/api/v1/intel/report` | Download Markdown threat report |
| `GET` | `/api/v1/access` | Per-IP access list — params: `days, country, verdict, sort, order, page, page_size` |
| `GET` | `/api/v1/access/map?days=N` | Countries and cities with malicious (HOSTILE / SUSPICIOUS) IPs |
| `GET` | `/api/v1/access/ip/{ip}?days=N` | IP sheet: days, top paths and user agents, Shield events — `N` = 1/7/30/90 (default 90); 400 if the IP is invalid, 404 if there is no data |

---

## Project Structure

```text
janus/
├── cmd/janus/main.go              # Wiring only: config, DI, worker & server lifecycle
├── go.mod                         # Go 1.25; minimal external deps
├── Dockerfile                     # Multi-stage → scratch image
├── docker-compose.yml             # Joins proxy-network + ai-network
├── .env.example                   # All environment variables documented
├── VERSION                        # SemVer (currently 1.3.0)
├── CHANGELOG.md                   # Full release history
├── configs/
│   └── policies.json              # Default security policies (embedded)
├── docs/
│   └── infographic.svg            # Architecture diagram
├── domain/                        # Pure domain layer — zero external deps
│   ├── analyst.go                 # AIInsights, RouterInsight, AggressivityAlert
│   ├── audit.go                   # AuditReport, RouterAudit, SecurityIssue
│   └── policy.go                  # Policy, DriftAlert
└── internal/
    ├── app/                       # Application / use-case layer
    │   ├── consult.go             # ExecutiveSummary use case
    │   ├── drift.go               # DetectDrift
    │   ├── intel.go               # ThreatIntelService
    │   ├── policy.go              # CheckPolicies, LoadPolicies
    │   ├── remediation.go         # FormatDockerLabels
    │   ├── review.go              # BanReviewWorker
    │   ├── trace.go               # JSONL audit trace writer
    │   └── worker.go              # AIAuditWorker (60-second ticker)
    ├── infrastructure/
    │   ├── firewall/shield.go     # ShieldService (blocklist YAML)
    │   ├── geoip/reader.go        # MaxMind GeoLite2 wrapper
    │   ├── llm/                   # vLLM client + all system prompts
    │   ├── logs/                  # AccessLogTailer + TrafficAnalyzer
    │   ├── storage/               # SQLiteRepository + JSON Repository
    │   ├── telegram/notifier.go   # Telegram alert sender
    │   └── traefik/               # Traefik API client + ACL mapper
    ├── pulse/                     # Prometheus text-format parser
    ├── security/                  # Security Scorer
    └── web/
        ├── api/                   # HTTP adapter
        │   ├── dto.go             # JSON response DTOs (Anti-Corruption Layer)
        │   ├── converters.go      # domain → DTO mappers
        │   └── server.go          # Server struct + route registration
        ├── auth/                  # Single-admin auth (argon2id, sessions, guard)
        └── static/
            ├── index.html         # Embedded Tailwind SPA (4 tabs)
            └── login.html         # Sign-in page
```

---

## Shield Setup (Traefik Integration)

For the IP blocklist to take effect in Traefik, mount the rules directory and enable the file provider:

```yaml
# traefik/docker-compose.yml (excerpt)
command:
  - --providers.file.directory=/rules
  - --providers.file.watch=true
  - --accesslog=true
  - --accesslog.filepath=/logs/access.log
  - --accesslog.format=json
volumes:
  - /opt/traefik/rules:/rules
  - /opt/janus/logs:/logs
```

That is all: Traefik refuses the blocked IPs on every site of the `websecure` entrypoint. If yours has another name, set `JANUS_BLOCK_ENTRYPOINTS`. While Janus is down there are no new blocks, and the temporary ones last until it is back.

Traefik looks at the address that connects to it, so on domains behind a proxy such as Cloudflare it sees the proxy and not the visitor.

### Moving away from `janus-gate`

Up to 1.2, blocking needed the `janus-gate@file` middleware. It is a `forwardAuth`: Traefik asks Janus before every request, and the sites that use it stop while Janus is down. It still works. To stop depending on it:

1. Update Janus and block a test IP. The Shield tab must say "refused by Traefik on every HTTPS site".
2. Remove `janus-gate@file` from Traefik (`--entrypoints.websecure.http.middlewares=janus-gate@file`) and from the labels of the sites, and recreate those containers.

To go back, add it again. HTTP entrypoints that serve sites without redirecting to HTTPS still need it.

## Site Options

The "⚙ Options" button of each router sets, for all the routers of the same domain:

- **Login** — whether the application has its own login, is protected in Traefik or is public on purpose. It only changes the score and the suggestions; it does not add a login.
- **Request limit per visitor** — normal (50 per second, bursts of 100) or relaxed (100 per second, bursts of 300).
- **Who can enter** — everyone, or only some IPs and ranges.

For the last two, Janus writes to `janus-sites.yaml` a copy of the routers of the site, with a priority one point higher and the extra rules. The compose file of the site is not touched. The copies follow the changes of the original within about 10 seconds while Janus is up; a change made while Janus is down only counts when it is back. Routers without a `Host()` rule are treated as separate sites. Needs SQLite (`JANUS_DB_PATH`).

---

## Self-Heal (recovering from a dynamic IP)

If your ISP hands out a dynamic public IP that changes every few months, you can end up locked out of the admin routes / dashboard after it rotates — the old IP is still in the whitelists, the new one isn't.

Set `JANUS_AUTO_WHITELIST_OWN_IP=true` to fix this: on every start (including a plain container restart), Janus queries an external IP-echo service (`api.ipify.org`, falling back to `ifconfig.me` / `icanhazip.com`) to learn the public IP it's reachable from, then adds it to:

- the **admin whitelist** (`janus-admin-whitelist@file` Traefik `ipAllowList`)
- the **trusted whitelist** (Shield immunity — never auto-blocked or flagged HOSTILE)

So when you get locked out, just restart the `janus` container (e.g. the Restart button in Portainer) — no config editing, no remembering IPs.

> This only makes sense when you access the dashboard from the same network Janus is exposed on (the common case for a home/self-hosted deployment) — the IP the echo service sees is the network's public IP, not your personal machine's IP if you're connecting remotely from elsewhere.

Old IPs are never removed automatically. Prune stale entries yourself from the **Shield** tab — each admin-whitelist and trusted-whitelist IP has a **×** button to remove it.

## GeoIP Setup (Threat Intelligence)

1. Register for a free MaxMind account at <https://www.maxmind.com>
2. Download `GeoLite2-City.mmdb`
3. Place it in the `data/` volume: `/opt/janus/data/GeoLite2-City.mmdb`

If the file is absent, Janus starts normally — geo fields will show `--`.

---

## Docker Network

Janus joins two existing external networks — it never creates them:

```yaml
networks:
  proxy-network:
    external: true   # shared with Traefik
  ai-network:
    external: true   # shared with vLLM container
```

---

## Versioning

Janus follows [Semantic Versioning](https://semver.org/). The current version is tracked in [VERSION](VERSION) and full release history in [CHANGELOG.md](CHANGELOG.md).

---

## Philosophy

Janus (the two-faced Roman god) looks in two directions simultaneously:

- **Inward** — reads Traefik's internal state and access logs
- **Outward** — presents clear, actionable intelligence for both DevOps and Developers

It does not replace Traefik's dashboard, Prometheus, or Grafana. It is the **fast, zero-configuration security bridge** for teams who need situational awareness and active defense without standing up a full observability stack.

---

## Author

Ricardo Grangeia — Software Engineer — Portugal

[![Website](https://img.shields.io/badge/Website-ricardo.grangeia.pt-blue)](https://ricardo.grangeia.dias)
[![Email](https://img.shields.io/badge/Email-Contact%20Me-red)](mailto:ricardo@grangeia.pt)

---

World map: made with [Natural Earth](https://www.naturalearthdata.com/) (1:110m Admin 0 – Countries, public domain).

## License

MIT — see [LICENSE](LICENSE).
