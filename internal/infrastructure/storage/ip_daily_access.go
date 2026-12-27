package storage

import (
	"database/sql"
	"time"

	"github.com/janus-project/janus/domain"
)

const (
	dayLayout = "2006-01-02"
	// Always written in UTC so that SQL MAX() on the text compares chronologically.
	lastSeenLayout = "2006-01-02T15:04:05Z07:00"
)

var _ domain.IPDailyAccessRepository = (*SQLiteRepository)(nil)

// The classification is always replaced: the caller sends the one already decided.
// Geo columns are left out of the conflict update on purpose: the first
// insertion of the day keeps its location.
const upsertDailyAccessSQL = `
	INSERT INTO ip_daily_access
		(day, ip, requests, count_2xx, count_4xx, count_5xx,
		 country_code, country_name, city, latitude, longitude, asn, asn_org, last_seen,
		 verdict, verdict_source)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(day, ip) DO UPDATE SET
		requests  = requests  + excluded.requests,
		count_2xx = count_2xx + excluded.count_2xx,
		count_4xx = count_4xx + excluded.count_4xx,
		count_5xx = count_5xx + excluded.count_5xx,
		last_seen = MAX(last_seen, excluded.last_seen),
		verdict        = excluded.verdict,
		verdict_source = excluded.verdict_source`

const upsertDailyRouterSQL = `
	INSERT INTO ip_daily_routers (day, ip, router, requests)
	VALUES (?, ?, ?, ?)
	ON CONFLICT(day, ip, router) DO UPDATE SET
		requests = requests + excluded.requests`

// A new value is only inserted while the (day, ip, kind) has fewer than max values;
// an existing value always adds up (ON CONFLICT). The WHERE also keeps SQLite's
// parser from reading ON CONFLICT as a join constraint of the SELECT.
const upsertDailyDetailSQL = `
	INSERT INTO ip_daily_details (day, ip, kind, value, requests)
	SELECT ?1, ?2, ?3, ?4, ?5
	WHERE EXISTS (SELECT 1 FROM ip_daily_details WHERE day = ?1 AND ip = ?2 AND kind = ?3 AND value = ?4)
	   OR (SELECT COUNT(*) FROM ip_daily_details WHERE day = ?1 AND ip = ?2 AND kind = ?3) < ?6
	ON CONFLICT(day, ip, kind, value) DO UPDATE SET requests = requests + excluded.requests`

// Ties are broken by router name so the result is deterministic.
const refreshTopRouterSQL = `
	UPDATE ip_daily_access SET top_router = COALESCE((
		SELECT router FROM ip_daily_routers
		WHERE day = ? AND ip = ?
		ORDER BY requests DESC, router ASC
		LIMIT 1), '')
	WHERE day = ? AND ip = ?`

// UpsertDaily adds each record's totals to its (day, IP) row in one transaction.
func (r *SQLiteRepository) UpsertDaily(records []domain.IPDailyAccess) error {
	if len(records) == 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	tx, err := r.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	stmts, err := prepareAll(tx, upsertDailyAccessSQL, upsertDailyRouterSQL, refreshTopRouterSQL, upsertDailyDetailSQL)
	if err != nil {
		return err
	}
	for _, s := range stmts {
		defer s.Close()
	}
	upsertAccess, upsertRouter, refreshTop, upsertDetail := stmts[0], stmts[1], stmts[2], stmts[3]

	for _, rec := range records {
		day := rec.Day.UTC().Format(dayLayout)
		loc := rec.Location
		if _, err := upsertAccess.Exec(
			day, rec.IP, rec.Requests, rec.Count2xx, rec.Count4xx, rec.Count5xx,
			loc.CountryCode, loc.CountryName, loc.City, loc.Latitude, loc.Longitude, loc.ASN, loc.ASNOrg,
			rec.LastSeen.UTC().Format(lastSeenLayout),
			string(rec.Classification.Verdict), string(rec.Classification.Source),
		); err != nil {
			return err
		}
		for router, n := range rec.Routers {
			if _, err := upsertRouter.Exec(day, rec.IP, router, n); err != nil {
				return err
			}
		}
		if _, err := refreshTop.Exec(day, rec.IP, day, rec.IP); err != nil {
			return err
		}
		if err := upsertDetails(upsertDetail, day, rec.IP, domain.AccessDetailPath, rec.Paths); err != nil {
			return err
		}
		if err := upsertDetails(upsertDetail, day, rec.IP, domain.AccessDetailUserAgent, rec.UserAgents); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// upsertDetails adds the counts of m to the (day, ip, kind) details, keeping at most kind.MaxPerDay values.
func upsertDetails(stmt *sql.Stmt, day, ip string, kind domain.AccessDetailKind, m map[string]int) error {
	for value, n := range m {
		if _, err := stmt.Exec(day, ip, string(kind), value, n, kind.MaxPerDay()); err != nil {
			return err
		}
	}
	return nil
}

// UpdateClassifications sets the classification of existing (day, IP) rows; missing rows are ignored.
func (r *SQLiteRepository) UpdateClassifications(day time.Time, changes map[string]domain.Classification) error {
	if len(changes) == 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	tx, err := r.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	stmts, err := prepareAll(tx, `UPDATE ip_daily_access SET verdict = ?, verdict_source = ? WHERE day = ? AND ip = ?`)
	if err != nil {
		return err
	}
	update := stmts[0]
	defer update.Close()

	d := day.UTC().Format(dayLayout)
	for ip, c := range changes {
		if _, err := update.Exec(string(c.Verdict), string(c.Source), d, ip); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func prepareAll(tx *sql.Tx, queries ...string) ([]*sql.Stmt, error) {
	stmts := make([]*sql.Stmt, 0, len(queries))
	for _, q := range queries {
		s, err := tx.Prepare(q)
		if err != nil {
			for _, prev := range stmts {
				prev.Close()
			}
			return nil, err
		}
		stmts = append(stmts, s)
	}
	return stmts, nil
}

// PurgeBefore deletes all access history (daily rows, details, Shield events) older than day
// and returns the number of ip_daily_access rows removed.
func (r *SQLiteRepository) PurgeBefore(day time.Time) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	cutoff := day.UTC().Format(dayLayout)
	tx, err := r.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck

	// at is RFC3339 in UTC, so it compares with a YYYY-MM-DD cutoff as text.
	for _, q := range []string{
		`DELETE FROM ip_daily_routers WHERE day < ?`,
		`DELETE FROM ip_daily_details WHERE day < ?`,
		`DELETE FROM shield_events WHERE at < ?`,
		`DELETE FROM ai_bot_visits WHERE day < ?`,
	} {
		if _, err := tx.Exec(q, cutoff); err != nil {
			return 0, err
		}
	}
	res, err := tx.Exec(`DELETE FROM ip_daily_access WHERE day < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return n, tx.Commit()
}

// DailyAccess returns every IP row of day, busiest first.
func (r *SQLiteRepository) DailyAccess(day time.Time) ([]domain.IPDailyAccess, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	rows, err := r.db.Query(`
		SELECT day, ip, requests, count_2xx, count_4xx, count_5xx,
		       country_code, country_name, city, latitude, longitude, asn, asn_org,
		       top_router, last_seen, verdict, verdict_source
		FROM ip_daily_access
		WHERE day = ?
		ORDER BY requests DESC`, day.UTC().Format(dayLayout))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.IPDailyAccess
	for rows.Next() {
		rec, err := scanDailyAccess(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func scanDailyAccess(rows *sql.Rows) (domain.IPDailyAccess, error) {
	var (
		rec                            domain.IPDailyAccess
		day, lastSeen, verdict, source string
	)
	loc := &rec.Location
	if err := rows.Scan(&day, &rec.IP, &rec.Requests, &rec.Count2xx, &rec.Count4xx, &rec.Count5xx,
		&loc.CountryCode, &loc.CountryName, &loc.City, &loc.Latitude, &loc.Longitude, &loc.ASN, &loc.ASNOrg,
		&rec.TopRouter, &lastSeen, &verdict, &source); err != nil {
		return rec, err
	}
	// An unknown stored value reads as UNKNOWN.
	rec.Classification.Verdict, _ = domain.ParseVerdict(verdict)
	rec.Classification.Source = domain.VerdictSource(source)
	var err error
	if rec.Day, err = time.Parse(dayLayout, day); err != nil {
		return rec, err
	}
	if rec.LastSeen, err = time.Parse(lastSeenLayout, lastSeen); err != nil {
		return rec, err
	}
	return rec, nil
}
