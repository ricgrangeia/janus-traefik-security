package storage

import (
	"database/sql"
	"fmt"
)

type migration struct {
	version int
	sql     string
}

// dbMigrations are applied in order on first run and on version upgrades.
// Each migration is idempotent — safe to replay if the version table already records it.
var dbMigrations = []migration{
	{1, `
		CREATE TABLE IF NOT EXISTS schema_versions (
			version INTEGER PRIMARY KEY
		);
	`},
	{2, `
		CREATE TABLE IF NOT EXISTS audits (
			id           INTEGER PRIMARY KEY AUTOINCREMENT,
			timestamp    DATETIME NOT NULL,
			overall_score INTEGER NOT NULL,
			ai_severity  INTEGER  NOT NULL DEFAULT 0,
			total_issues INTEGER  NOT NULL DEFAULT 0,
			shadow_api_count INTEGER NOT NULL DEFAULT 0,
			drift_count  INTEGER  NOT NULL DEFAULT 0,
			tokens_used  INTEGER  NOT NULL DEFAULT 0,
			latency_ms   INTEGER  NOT NULL DEFAULT 0,
			is_fallback  INTEGER  NOT NULL DEFAULT 0
		);
		CREATE INDEX IF NOT EXISTS idx_audits_timestamp ON audits(timestamp);
	`},
	{3, `
		CREATE TABLE IF NOT EXISTS router_results (
			id                  INTEGER PRIMARY KEY AUTOINCREMENT,
			audit_id            INTEGER NOT NULL REFERENCES audits(id),
			router_name         TEXT    NOT NULL,
			score               INTEGER NOT NULL,
			severity            INTEGER NOT NULL DEFAULT 0,
			ai_reasoning        TEXT    NOT NULL DEFAULT '',
			remediation_snippet TEXT    NOT NULL DEFAULT '',
			issue_codes         TEXT    NOT NULL DEFAULT ''
		);
		CREATE INDEX IF NOT EXISTS idx_rr_audit   ON router_results(audit_id);
		CREATE INDEX IF NOT EXISTS idx_rr_router  ON router_results(router_name);
	`},
	// Per-router counts are kept apart so the day's top router stays correct
	// across analyzer cycles and restarts.
	{4, `
		CREATE TABLE IF NOT EXISTS ip_daily_access (
			day          TEXT    NOT NULL,
			ip           TEXT    NOT NULL,
			requests     INTEGER NOT NULL DEFAULT 0,
			count_2xx    INTEGER NOT NULL DEFAULT 0,
			count_4xx    INTEGER NOT NULL DEFAULT 0,
			count_5xx    INTEGER NOT NULL DEFAULT 0,
			country_code TEXT    NOT NULL DEFAULT '',
			country_name TEXT    NOT NULL DEFAULT '',
			city         TEXT    NOT NULL DEFAULT '',
			latitude     REAL    NOT NULL DEFAULT 0,
			longitude    REAL    NOT NULL DEFAULT 0,
			asn          INTEGER NOT NULL DEFAULT 0,
			asn_org      TEXT    NOT NULL DEFAULT '',
			top_router   TEXT    NOT NULL DEFAULT '',
			last_seen    TEXT    NOT NULL,
			PRIMARY KEY (day, ip)
		);
		CREATE TABLE IF NOT EXISTS ip_daily_routers (
			day      TEXT    NOT NULL,
			ip       TEXT    NOT NULL,
			router   TEXT    NOT NULL,
			requests INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (day, ip, router)
		);
	`},
	// verdict/verdict_source defaults must match domain.VerdictUnknown and domain.VerdictSourceRules.
	{5, `
		ALTER TABLE ip_daily_access ADD COLUMN verdict        TEXT NOT NULL DEFAULT 'UNKNOWN';
		ALTER TABLE ip_daily_access ADD COLUMN verdict_source TEXT NOT NULL DEFAULT 'RULES';
	`},
	// kind values are domain.AccessDetailKind; action/origin are domain.ShieldAction/ShieldOrigin.
	// The primary keys start with day, so the IP sheet needs the per-IP indexes.
	{6, `
		CREATE TABLE IF NOT EXISTS ip_daily_details (
			day      TEXT    NOT NULL,
			ip       TEXT    NOT NULL,
			kind     TEXT    NOT NULL,
			value    TEXT    NOT NULL,
			requests INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (day, ip, kind, value)
		);
		CREATE INDEX IF NOT EXISTS idx_ip_daily_details_ip ON ip_daily_details(ip, kind, day);
		CREATE INDEX IF NOT EXISTS idx_ip_daily_access_ip  ON ip_daily_access(ip, day);
		CREATE TABLE IF NOT EXISTS shield_events (
			id           INTEGER PRIMARY KEY AUTOINCREMENT,
			ip           TEXT    NOT NULL,
			action       TEXT    NOT NULL,
			origin       TEXT    NOT NULL,
			duration_min INTEGER NOT NULL DEFAULT 0,
			at           TEXT    NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_shield_events_ip ON shield_events(ip, at);
	`},
	// One row per day whose daily digest was sent, so a restart does not send it again.
	{7, `
		CREATE TABLE IF NOT EXISTS daily_digests (
			day     TEXT NOT NULL PRIMARY KEY,
			sent_at TEXT NOT NULL
		);
	`},
	// dimension is domain.TrafficDimension; hour and at are UTC text in lastSeenLayout.
	// The traffic_hourly key starts with hour, so the same-hour lookups and the purge use it.
	{8, `
		CREATE TABLE IF NOT EXISTS traffic_hourly (
			hour      TEXT    NOT NULL,
			dimension TEXT    NOT NULL,
			key       TEXT    NOT NULL,
			label     TEXT    NOT NULL DEFAULT '',
			requests  INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (hour, dimension, key)
		);
		CREATE TABLE IF NOT EXISTS spike_alerts (
			id        INTEGER PRIMARY KEY AUTOINCREMENT,
			dimension TEXT    NOT NULL,
			key       TEXT    NOT NULL,
			label     TEXT    NOT NULL DEFAULT '',
			hour      TEXT    NOT NULL,
			requests  INTEGER NOT NULL,
			baseline  REAL    NOT NULL,
			at        TEXT    NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_spike_alerts_at ON spike_alerts(at);
	`},
	// site is a key of domain.Site; login and rate_limit are domain.LoginKind and domain.RateLevel.
	{9, `
		CREATE TABLE IF NOT EXISTS site_options (
			site        TEXT NOT NULL PRIMARY KEY,
			login       TEXT NOT NULL DEFAULT '',
			rate_limit  TEXT NOT NULL DEFAULT '',
			allowed_ips TEXT NOT NULL DEFAULT ''
		);
	`},
	// One row per day, visitor and trap. solved_at is empty until the visitor follows the
	// instruction; opened_by is another address that used the code given to this one.
	{10, `
		ALTER TABLE site_options ADD COLUMN trap_path TEXT NOT NULL DEFAULT '';
		CREATE TABLE IF NOT EXISTS trap_visits (
			day        TEXT    NOT NULL,
			ip         TEXT    NOT NULL,
			host       TEXT    NOT NULL,
			path       TEXT    NOT NULL,
			user_agent TEXT    NOT NULL DEFAULT '',
			visits     INTEGER NOT NULL DEFAULT 0,
			last_seen  TEXT    NOT NULL,
			solved_at  TEXT    NOT NULL DEFAULT '',
			solve_ms   INTEGER NOT NULL DEFAULT 0,
			opened_by  TEXT    NOT NULL DEFAULT '',
			PRIMARY KEY (day, ip, host, path)
		);
	`},
	// bot is the name of a domain.AIBot and ip_check a domain.AIBotCheck.
	{11, `
		CREATE TABLE IF NOT EXISTS ai_bot_visits (
			day       TEXT    NOT NULL,
			ip        TEXT    NOT NULL,
			bot       TEXT    NOT NULL,
			router    TEXT    NOT NULL DEFAULT '',
			requests  INTEGER NOT NULL DEFAULT 0,
			last_seen TEXT    NOT NULL,
			ip_check  TEXT    NOT NULL DEFAULT '',
			PRIMARY KEY (day, ip, bot, router)
		);
	`},
	// block_bots holds domain.AIBotKind values separated by commas.
	{12, `
		ALTER TABLE ai_bot_visits ADD COLUMN refused    INTEGER NOT NULL DEFAULT 0;
		ALTER TABLE site_options  ADD COLUMN block_bots TEXT    NOT NULL DEFAULT '';
	`},
}

// migrateUp runs all pending migrations in order.
func migrateUp(db *sql.DB) error {
	// Bootstrap the versions table itself (migration 1 is special).
	if _, err := db.Exec(dbMigrations[0].sql); err != nil {
		return fmt.Errorf("bootstrap schema_versions: %w", err)
	}

	for _, m := range dbMigrations[1:] {
		var exists int
		_ = db.QueryRow(`SELECT COUNT(*) FROM schema_versions WHERE version = ?`, m.version).Scan(&exists)
		if exists > 0 {
			continue
		}
		if _, err := db.Exec(m.sql); err != nil {
			return fmt.Errorf("migration %d: %w", m.version, err)
		}
		if _, err := db.Exec(`INSERT INTO schema_versions(version) VALUES(?)`, m.version); err != nil {
			return fmt.Errorf("record migration %d: %w", m.version, err)
		}
	}
	return nil
}
