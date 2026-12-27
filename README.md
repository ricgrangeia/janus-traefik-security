# Janus — Traefik Security Bridge

[![CI](https://github.com/ricgrangeia/janus-traefik-security/actions/workflows/ci.yml/badge.svg)](https://github.com/ricgrangeia/janus-traefik-security/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-1.8.0-6366f1)
![Go](https://img.shields.io/badge/Go-1.25-00ADD8)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Janus runs next to Traefik and answers three questions: **what am I exposing, who is attacking it, and how do I stop them?** It is a single Go container with its own dashboard. It scores the security of every route, shows who visits your server and from where, and has Traefik refuse the hostile IPs.

**Your sites do not depend on it.** Janus writes the rules and Traefik enforces them by itself, so if Janus stops, the sites and the blocks keep working. The one exception is the older [`janus-gate`](#moving-away-from-janus-gate) middleware.

![How Janus works with Traefik](docs/infographic.svg)

## Contents

- [What it does](#what-it-does)
- [Quick start](#quick-start)
- [Dashboard login](#dashboard-login)
- [Blocking IPs](#blocking-ips)
- [Site options](#site-options)
- [Optional extras](#optional-extras): GeoIP, AI, Telegram, policies, dynamic IP
- [Configuration](#configuration)
- [API](#api)
- [Development](#development)

---

## What it does

| Tab | What you get |
| --- | --- |
| **Dashboard** | A 0–100 security score, the problems of each route with a "Copy Fix" snippet, the error rate of each service, configuration changes since the last audit, and the options of each site |
| **Policies** | Your own rules, such as "every `*admin*` route needs a login", and which routes break them |
| **Shield** | Blocked IPs with their recent activity, manual block and unblock, trusted IPs and the admin allowlist |
| **Access** | Every IP of the last 90 days with country, operator and verdict, a world map of the malicious ones, traffic spikes, and a history sheet for each IP |
| **Intelligence** | AI analysis of the 20 most active IPs: verdicts, groups of attackers, countries, and a report to download |

### How the score works

Each route starts at 100 and loses points for what is missing. The global score is the average of the routes; routes that only redirect do not count.

| Check | Points |
| --- | --- |
| `SEC-001` No authentication middleware | −40 |
| `SEC-002` No TLS on the secure entrypoint | −30 |
| `SEC-003` No rate limit | −20 |
| `SEC-004` No IP allowlist | −10 |

Sites with their own login, or public on purpose, can be marked as such in the [site options](#site-options) and stop losing points for `SEC-001`.

### What each part needs

| To have | You need |
| --- | --- |
| Score, policies, Copy Fix | Traefik API |
| Error rate per service | Traefik Prometheus metrics |
| Blocks and site options | A rules directory shared with Traefik |
| Access tab and spike alerts | Traefik access log in JSON |
| Countries and operators | [GeoIP databases](#geoip) |
| Intelligence tab, automatic blocks, reviews | An [AI server](#ai) and the access log |

---

## Quick start

You need Docker with Compose and a running Traefik v3.

### 1. Prepare Traefik

Add this to the Traefik you already have:

```yaml
services:
  traefik:
    command:
      # API and metrics, which Janus reads through the Docker network
      - --api.insecure=true
      - --metrics.prometheus=true
      # Directory where Janus writes the rules
      - --providers.file.directory=/rules
      - --providers.file.watch=true
      # Access log
      - --accesslog=true
      - --accesslog.format=json
      - --accesslog.filepath=/var/log/traefik/access.log
      - --accesslog.fields.headers.names.User-Agent=keep
    volumes:
      - /opt/traefik/rules:/rules
      - /var/log/traefik:/var/log/traefik
    networks:
      - proxy-network
```

> ⚠ `--api.insecure=true` opens the Traefik API on port 8080 with no password. **Do not publish that port** (`8080:8080`): Janus reaches it through `proxy-network`.

Do not filter the access log by status code, or Janus will not see all the traffic.

### 2. Get Janus

```bash
git clone https://github.com/ricgrangeia/janus-traefik-security.git
cd janus-traefik-security
cp .env.example .env

# Janus joins two existing networks. Create the ones you do not have:
docker network create proxy-network   # shared with Traefik
docker network create ai-network      # shared with the AI server; needed even without one
```

In `.env`, leave `VLLM_API_URL` empty if you have no AI server, and set `TRAEFIK_LOG_DIR` if the log is not in `/var/log/traefik`.

### 3. Set a password

```bash
docker compose run --rm janus hash-password
```

Type a password and paste the result into `.env`, **between single quotes**:

```env
JANUS_ADMIN_PASSWORD_HASH='$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>'
```

> ⚠ Without this, anyone who reaches the port controls Janus.

### 4. Start

```bash
docker compose up --build -d
```

Open <http://localhost:9090>. With the `JANUS_BIND=127.0.0.1` of `.env.example`, the port only answers on the server itself. To reach the dashboard from elsewhere, publish it through Traefik over HTTPS, like any other site.

---

## Dashboard login

There is one administrator, with a password and an optional second step.

### Second step with an authenticator app

It works with Bitwarden Authenticator and other apps of 6-digit codes (TOTP).

1. In the dashboard, open **🔐 Login code**, at the top.
2. Scan the QR code with the app, or type the key into it.
3. Type the code the app shows and choose **Turn on**.

- Each code works only once and changes every 30 seconds, so the clock of the server must be right.
- After the right password, 5 wrong codes close the login to everyone for 15 minutes. Restarting Janus opens it.
- **Lost the phone?** Delete `/opt/janus/data/totp_secret` on the server and restart Janus.

To set it by configuration instead, `docker compose run --rm janus totp-setup` gives a `JANUS_TOTP_SECRET=...` line for `.env`. The dashboard then cannot change it; if you lose the phone, empty it and run `docker compose up -d`.

### Good to know

- Five failed logins in 15 minutes lock that IP out.
- Sessions end after 8 hours without use, or when Janus restarts.
- `JANUS_API_TOKEN` is for scripts (`Authorization: Bearer …`) and does not ask for a code. Leave it empty if you do not need it.
- `X-Forwarded-For` is only trusted when it comes from the host in `TRAEFIK_API_URL`.

<details>
<summary><b>"invalid credentials" with the right password?</b></summary>

The hash contains `$`, which Docker Compose replaces. Use the form for the place where you put it, never both together:

- In `.env`, single quotes and the hash untouched: `JANUS_ADMIN_PASSWORD_HASH='$argon2id$v=19$...'`
- Directly in `docker-compose.yml`, no quotes and every `$` doubled: `JANUS_ADMIN_PASSWORD_HASH: $$argon2id$$v=19$$...`
- In the "Environment variables" panel of Portainer, the hash as it is.

Check what the container received; it must have single `$` signs:

```bash
docker inspect janus --format '{{range .Config.Env}}{{println .}}{{end}}' | grep JANUS_ADMIN
```

</details>

---

## Blocking IPs

Traefik refuses the blocked IPs on every site of the `websecure` entrypoint. If yours has another name, set `JANUS_BLOCK_ENTRYPOINTS`.

- **Manual blocks** are permanent until you remove them.
- **Automatic blocks** start at 30 minutes and grow with each repeat within 24 hours, up to 24 hours. They need the AI server, and only reach IPs that the access log shows misbehaving.
- **Trusted IPs** are never blocked, and Cloudflare addresses never automatically.
- While Janus is down there are no new blocks, and the temporary ones last until it is back.

> ⚠ **Behind Cloudflare or another proxy**, Traefik sees the address of the proxy and not the visitor's. Do not block those addresses, and do not limit those sites to a list of IPs: you would shut out real visitors. Many visitors also share one address there, and so share the request limit.

### Moving away from `janus-gate`

Up to 1.2, blocking needed the `janus-gate@file` middleware, with which Traefik asks Janus before every request. It still works, but the sites that use it stop while Janus is down. To stop depending on it:

1. Before updating, review the blocked IPs: old blocks start to apply to every HTTPS site.
2. Update Janus and block a test IP. The Shield tab must say "refused by Traefik on every HTTPS site".
3. Remove `janus-gate@file` from Traefik (`--entrypoints.websecure.http.middlewares=janus-gate@file`) and from the labels of the sites, and recreate those containers.

To go back, add it again. HTTP entrypoints that serve sites without redirecting to HTTPS still need it.

---

## Site options

The "⚙ Options" button of each route applies to every route of the same domain, without touching the compose file of the site:

- **Login:** the application has its own login, is protected in Traefik, or is public on purpose. It only changes the score and the suggestions; it does not add a login.
- **Request limit per visitor:** normal (50 per second, bursts of 100) or relaxed (100 per second, bursts of 300).
- **Who can enter:** everyone, or only some IPs and ranges.
- **Block AI bots:** refuses the bots that say who they are, by purpose. See [below](#declared-ai-bots).
- **Trap for AI agents:** a false page that shows who follows its instruction. See [below](#trap-for-ai-agents).

> ⚠ **Changes to a site made while Janus is down do not count until it is back.** With a limit or a list of IPs, Traefik goes on using Janus's copy of the routes. If you add a login to such a site in that time, **it stays open without the login**. Start Janus, or delete `janus-sites.yaml`, before relying on the change.

The options follow the domains in `Host()`. A route that reaches the same site in another way, with `HostRegexp()` or without a domain, does not get them; the window warns you when there is one. Routes without `Host()` are treated as separate sites.

<details>
<summary><b>How it works</b></summary>

For the limit and the IPs, Janus writes to `janus-sites.yaml` a copy of the routers of the site, with the extra rules and a priority one point higher. The copies follow changes to the originals within about 10 seconds while Janus is up.

</details>

### Trap for AI agents

Write a path in "Trap for AI agents", such as `/backup/`, and Janus serves a false page there. The page tells, in plain English, how to find a second address, which is never written. A plain scanner stops at the page; an AI agent usually reads the instruction and goes on. The result, with the seconds it took, is in the Access tab, and Telegram gets one alert per IP and day.

- **It is a strong sign, not proof:** a curious person can do the same. Nobody is blocked.
- **Choose a path the site does not use.** Everything under it stops reaching the application. Attackers often look for `/backup/`, `/old/` or `/admin-backup/`.
- **To make it easier to find,** add the path to the `robots.txt` of the site. Well-behaved bots will stay away, and those who ignore the file will look:

  ```
  User-agent: *
  Disallow: /backup/
  ```

- **Each code belongs to one IP.** If another address opens it, Janus notes it but does not accuse that address, which may only have been sent the link.
- Visits to the trap do not count for the error rate or appear in the list of IPs, so they cannot hide an attack. Behind the Cloudflare proxy, Janus sees Cloudflare's address.
- The trap has a port of its own (`JANUS_TRAP_PORT`), which has neither the login nor the API. Do not publish it. While Janus is down, only the trap stops answering.

### Declared AI bots

The Access tab shows which AI bots visit your sites, such as GPTBot or PerplexityBot, whether they collect pages for training, for searches or because a user asked, and the routes they use. A filter shows only their IPs.

- **It is what the visitor says about itself.** Anyone can use the name of a bot, and an agent that hides does not appear.
- **✓ or ✗:** when the company publishes the addresses of its bot, Janus checks them. ✗ means that the address is not on that list, so the name is probably false. "Not checked" means that there is no list, that it could not be read, or that the visitor is behind Cloudflare.
- To check, Janus downloads the list from the site of the company, at most once a day and only after a visit from a bot with that name. It sends nothing about your sites or visitors.
- **To block them on a site,** choose the purposes in its "⚙ Options": training, search or user requests. It is off by default. Traefik answers with a 403, also while Janus is down; only `/robots.txt` stays open, so that they can read what you ask of them. Blocking search and user requests can take the site out of the answers people get from an AI. Blocked requests do not count as errors of the IP.
- Traefik must keep the user agent in the access log (`--accesslog.fields.headers.names.User-Agent=keep`).

### Removing Janus

Stopping the container is not enough, because Traefik keeps the rules. Remove `janus-gate@file` and `janus-admin-whitelist@file` from wherever you use them, and then delete `janus-sites.yaml` and `janus-middleware.yaml` from the rules directory.

---

## Optional extras

### GeoIP

Shows the country, city and operator of each IP, and is needed for the map and the spike alerts.

1. Create a free account at [MaxMind](https://www.maxmind.com).
2. Download `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb`.
3. Put both in `/opt/janus/data/` and restart Janus.

The second one tells who operates the address, such as Amazon or Hetzner, which keeps Google, Akamai and other large networks from being blocked automatically. Without the files Janus still works and shows `--`.

### AI

Set `VLLM_API_URL` to a [vLLM](https://github.com/vllm-project/vllm) server, or another one with an OpenAI-compatible API, reachable through `ai-network`. The AI explains the problems found, looks for scans and exposed APIs, classifies the most active IPs and comments on manual blocks. **It receives the names of your routes and the IPs of your visitors**, so prefer a server of your own.

### Telegram

Set `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` to be told about threats, automatic blocks and unblocks, and traffic spikes. `JANUS_DAILY_DIGEST_AT` adds a daily summary.

A **spike** is when the requests of a country or operator in the current hour are above `JANUS_SPIKE_FACTOR` times the average of the same hour on the 7 previous days, with at least `JANUS_SPIKE_MIN_REQUESTS`. The same one is not repeated for 1 hour. In the first 7 days the average is low, so mostly the minimum applies.

### Policies

Put your rules in `/opt/janus/configs/policies.json`, in the format of [configs/policies.json](configs/policies.json), and restart Janus. Without the file, Janus uses its built-in rules.

### Dynamic home IP

If your public IP changes and leaves you out of the admin allowlist, set `JANUS_AUTO_WHITELIST_OWN_IP=true`. At each start Janus asks an external service (`api.ipify.org`, or `ifconfig.me` / `icanhazip.com`) for its public IP, and adds it to the admin allowlist and to the trusted IPs. Restarting the container is then enough to get back in.

It only makes sense when you open the dashboard from the same network where Janus runs. Old IPs are never removed; do it in the Shield tab.

---

## Configuration

Everything is set with environment variables. The defaults are those of Janus itself; [docker-compose.yml](docker-compose.yml) and [.env.example](.env.example) change some of them. An empty value means the default.

### Core

| Variable | Default | Description |
| --- | --- | --- |
| `TRAEFIK_API_URL` | `http://traefik:8080` | Traefik API address |
| `JANUS_PORT` | `9090` | Port Janus listens on |
| `JANUS_BIND` | `0.0.0.0` | Host address the port is published on (compose only). Prefer `127.0.0.1` |
| `JANUS_ALERT_THRESHOLD` | `0.10` | Error rate that raises an alert (0.10 = 10 %) |
| `JANUS_POLICIES_PATH` | `/configs/policies.json` | Policies file |

### Login

| Variable | Default | Description |
| --- | --- | --- |
| `JANUS_ADMIN_PASSWORD_HASH` | *(empty)* | Password hash, from `janus hash-password`. Empty = **dashboard open to anyone** |
| `JANUS_TOTP_SECRET` | *(empty)* | Second step set by configuration, from `janus totp-setup`. Empty = managed in the dashboard. Without a password hash, nobody can sign in |
| `JANUS_TOTP_PATH` | `/app/data/totp_secret` | Where the dashboard keeps the key of the second step |
| `JANUS_API_TOKEN` | *(empty)* | Token for scripts |

### Blocks and sites

| Variable | Default | Description |
| --- | --- | --- |
| `JANUS_SHIELD_PATH` | `/rules/janus-middleware.yaml` | File with the blocks. The site rules go to `janus-sites.yaml` in the same directory |
| `JANUS_BLOCK_ENTRYPOINTS` | `websecure` | HTTPS entrypoints where Traefik refuses the blocked IPs, separated by commas. `off` leaves it to `janus-gate` |
| `JANUS_BLOCK_BASE_MIN` | `30` | Minutes of the first automatic block |
| `JANUS_BLOCK_STEP_MIN` | `30` | Minutes added for each repeat within 24 hours |
| `JANUS_BLOCK_MAX_MIN` | `1440` | Longest automatic block, in minutes |
| `JANUS_INTERNAL_URL` | `http://janus:9090` | Address Traefik uses to reach Janus, for `janus-gate` and, with its own port, for the trap |
| `JANUS_TRAP_PORT` | `9091` | Port of the trap, reached only by Traefik |
| `JANUS_AUTO_WHITELIST_OWN_IP` | `false` | See [Dynamic home IP](#dynamic-home-ip) |

### Access log and data

| Variable | Default | Description |
| --- | --- | --- |
| `TRAEFIK_LOG_DIR` | `/var/log/traefik` | Host directory of the Traefik log (compose only) |
| `JANUS_ACCESS_LOG_PATH` | `/logs/access.log` | Log path inside the container. The compose file uses `/traefik-logs/access.log` |
| `JANUS_DB_PATH` | `/app/data/janus.db` | SQLite database |
| `JANUS_ACCESS_RETENTION_DAYS` | `90` | Days of access history to keep |
| `JANUS_SHIELD_STATE_PATH` | `/app/data/shield_state.json` | Blocked IPs, kept across restarts |
| `JANUS_WHITELIST_PATH` | `/app/data/whitelist.json` | Trusted IPs |
| `JANUS_GEOIP_DB_PATH` | `/app/data/GeoLite2-City.mmdb` | Cities and countries |
| `JANUS_GEOIP_ASN_DB_PATH` | `/app/data/GeoLite2-ASN.mmdb` | Operators |

### AI

| Variable | Default | Description |
| --- | --- | --- |
| `VLLM_API_URL` | *(empty)* | Server address. Empty = no AI |
| `VLLM_MODEL` | `qwen2.5-7b-instruct` | Model name |
| `VLLM_API_KEY` | *(empty)* | Key, if the server asks for one |
| `VLLM_MAX_TOKENS` | `4096` | Most the AI may write in one reply. Raise it if replies are cut short; the question and the reply must fit in the context of the model |
| `JANUS_ENV` | `production` | Environment name told to the AI |
| `JANUS_KNOWN_MIDDLEWARES` | *(empty)* | Middlewares the AI should consider trusted, separated by commas |
| `JANUS_AUDITORIA_INTERVAL` | `480` | Seconds between audits |
| `JANUS_BANREVIEW_INTERVAL` | `1800` | Seconds between reviews of the blocks |
| `JANUS_THREAT_INTERVAL` | `0` | Seconds between analyses of the active IPs. `0` = only by hand |
| `JANUS_AUTO_BLOCK_MIN` | `10` | Severity (1–10) from which the audit blocks an IP |
| `JANUS_INTEL_AUTOBLOCK` | `false` | Also block the IPs the analysis calls HOSTILE |
| `JANUS_INTEL_AUTOBLOCK_MIN_HITS` | `20` | Fewest requests before an IP can be blocked automatically |
| `JANUS_INTEL_AUTOBLOCK_MIN_ERROR_RATE` | `0.8` | Lowest error rate before an IP can be blocked automatically |
| `JANUS_INTEL_AUTOBLOCK_MAX_PER_RUN` | `3` | Most blocks in each analysis |
| `JANUS_INTEL_AUTOBLOCK_ASN_ALLOWLIST` | *(empty)* | More operators (ASN numbers) the analysis never blocks, besides Cloudflare, Google and other large networks |
| `JANUS_AI_TRACE_PATH` | `/logs/ai_audit_trace.json` | Log of the AI audits |

### Alerts

| Variable | Default | Description |
| --- | --- | --- |
| `TELEGRAM_BOT_TOKEN` | *(empty)* | Bot token. Empty = no Telegram |
| `TELEGRAM_CHAT_ID` | *(empty)* | Chat that receives the messages |
| `TELEGRAM_SEVERITY_THRESHOLD` | `8` | Severity (1–10) from which a threat is sent |
| `TELEGRAM_API_URL` | `https://api.telegram.org` | Bot API server, to use a proxy |
| `JANUS_DAILY_DIGEST_AT` | *(empty)* | UTC time (`HH:MM`) of the summary of the previous day. Empty = none |
| `JANUS_SPIKE_ALERTS` | `true` | Traffic spike alerts |
| `JANUS_SPIKE_FACTOR` | `5` | Times the usual traffic that count as a spike |
| `JANUS_SPIKE_MIN_REQUESTS` | `200` | Fewest requests in the hour for a spike |

---

## API

Send `Authorization: Bearer <JANUS_API_TOKEN>`.

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/status` | Full security audit |
| `GET` | `/api/v1/history` | Past audits |
| `GET` | `/api/v1/trend?days=30` | Score over time |
| `GET` | `/api/v1/ai-insights` | Latest AI audit |
| `GET` | `/api/v1/ai/consult` | Executive summary written by the AI |
| `GET` | `/api/v1/shield` | Blocked IPs and their activity |
| `POST` | `/api/v1/shield/block` | Block: `{"ip":"203.0.113.5"}`. A Cloudflare address also needs `?force=true` |
| `POST` | `/api/v1/shield/unblock` | Unblock: `{"ip":"203.0.113.5"}` |
| `GET` `POST` `DELETE` | `/api/v1/shield/admin-whitelist` | Admin allowlist; to change it, `{"ip":"203.0.113.5"}` |
| `GET` `POST` `DELETE` | `/api/v1/intel/whitelist` | Trusted IPs; to change them, `{"ip":"203.0.113.5"}` |
| `GET` | `/api/v1/site?router=app@docker` | Options of a site, and whether Traefik is applying them |
| `PUT` | `/api/v1/site` | Replace them (see below) |
| `GET` | `/api/v1/trap` | Visits to the traps in the last 30 days |
| `GET` | `/api/v1/access` | IPs seen. Parameters: `days`, `country`, `verdict`, `ai_bot` (`any`, `training`, `search` or `user`), `sort`, `order`, `page`, `page_size` |
| `GET` | `/api/v1/access/map?days=7` | Countries and cities of the malicious IPs |
| `GET` | `/api/v1/access/ai-bots?days=7` | Declared AI bots, their purpose and the routes they use |
| `GET` | `/api/v1/access/alerts` | Recent traffic spikes |
| `GET` | `/api/v1/access/ip/{ip}?days=90` | History of an IP |
| `GET` | `/api/v1/intel` | Latest analysis of the active IPs |
| `POST` | `/api/v1/intel/analyze` | Start an analysis |
| `GET` | `/api/v1/intel/ip-activity?ip=203.0.113.5` | Recent errors of an IP |
| `GET` | `/api/v1/intel/report` | Report in Markdown |

`days` is 1, 7, 30 or 90 in the access calls. The options of a site:

```json
{"router": "app@docker", "login": "app", "rate_limit": "relaxed", "allowed_ips": [], "trap_path": "", "block_ai_bots": ["training"]}
```

`login` is `app`, `traefik`, `public` or empty; `rate_limit` is `normal`, `relaxed` or empty; `block_ai_bots` takes `training`, `search` and `user`. A field left out is turned off.

---

## Development

```bash
go test -race ./...
```

```text
cmd/janus/            Configuration and start-up
domain/               Rules and types, with no dependencies
internal/
├── app/              Use cases and background workers
├── infrastructure/   Traefik, blocks, logs, GeoIP, SQLite, AI, Telegram
├── pulse/            Error rate per service
├── security/         Security score
└── web/              API, login and dashboard (embedded in the binary)
```

Janus follows [Semantic Versioning](https://semver.org/). See the [changelog](CHANGELOG.md) for what changed in each version.

---

## About the name

Janus is the Roman god of doorways, with one face looking in and the other looking out. This project does not replace the Traefik dashboard, Prometheus or Grafana: it is for whoever wants to know what is exposed, and defend it, without setting up a full monitoring stack.

---

## Author

Ricardo Grangeia — Software Engineer — Portugal

[![Website](https://img.shields.io/badge/Website-ricardo.grangeia.pt-blue)](https://ricardo.grangeia.pt)
[![Email](https://img.shields.io/badge/Email-Contact%20Me-red)](mailto:ricardo@grangeia.pt)

---

World map: made with [Natural Earth](https://www.naturalearthdata.com/) (1:110m Admin 0 – Countries, public domain).

## License

MIT — see [LICENSE](LICENSE).
