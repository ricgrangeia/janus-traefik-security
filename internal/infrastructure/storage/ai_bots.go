package storage

import (
	"strings"
	"time"

	"github.com/janus-project/janus/domain"
)

var _ domain.AIBotRepository = (*SQLiteRepository)(nil)

// maxAIBotRowsPerDay stops an attacker with many addresses from filling the disk.
const maxAIBotRowsPerDay = 5000

// A new row is only inserted while the day has room; an existing one always adds up.
// A visit that could not be checked does not erase an earlier answer.
const upsertAIBotVisitSQL = `
	INSERT INTO ai_bot_visits (day, ip, bot, router, requests, last_seen, ip_check, refused)
	SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?9
	WHERE EXISTS (SELECT 1 FROM ai_bot_visits WHERE day = ?1 AND ip = ?2 AND bot = ?3 AND router = ?4)
	   OR (SELECT COUNT(*) FROM ai_bot_visits WHERE day = ?1) < ?8
	ON CONFLICT(day, ip, bot, router) DO UPDATE SET
		requests  = requests + excluded.requests,
		refused   = refused + excluded.refused,
		last_seen = MAX(last_seen, excluded.last_seen),
		ip_check  = CASE WHEN excluded.ip_check <> '' THEN excluded.ip_check ELSE ip_check END`

// AddAIBotVisits adds the visits to the stored days in one transaction.
func (r *SQLiteRepository) AddAIBotVisits(visits []domain.AIBotVisit) error {
	if len(visits) == 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	tx, err := r.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	stmts, err := prepareAll(tx, upsertAIBotVisitSQL)
	if err != nil {
		return err
	}
	defer stmts[0].Close()
	for _, v := range visits {
		if _, err := stmts[0].Exec(v.Day.UTC().Format(dayLayout), v.IP, v.Bot, v.Router, v.Requests,
			v.LastSeen.UTC().Format(lastSeenLayout), string(v.Check), maxAIBotRowsPerDay, v.Refused); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// AIBotSummaries returns the bots seen in the period, busiest first.
func (r *SQLiteRepository) AIBotSummaries(from, to time.Time) ([]domain.AIBotSummary, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, t := from.UTC().Format(dayLayout), to.UTC().Format(dayLayout)

	rows, err := r.db.Query(`
		SELECT bot, COUNT(DISTINCT ip), SUM(requests), SUM(refused),
		       SUM(CASE WHEN ip_check = ? THEN requests ELSE 0 END),
		       SUM(CASE WHEN ip_check = ? THEN requests ELSE 0 END), MAX(last_seen)
		FROM ai_bot_visits WHERE day BETWEEN ? AND ?
		GROUP BY bot ORDER BY SUM(requests) DESC, bot`,
		string(domain.AIBotConfirmed), string(domain.AIBotNotListed), f, t)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.AIBotSummary{}
	index := map[string]int{}
	for rows.Next() {
		var s domain.AIBotSummary
		var lastSeen string
		if err := rows.Scan(&s.Bot, &s.IPs, &s.Requests, &s.Refused, &s.Confirmed, &s.NotListed, &lastSeen); err != nil {
			return nil, err
		}
		if s.LastSeen, err = time.Parse(lastSeenLayout, lastSeen); err != nil {
			return nil, err
		}
		index[s.Bot] = len(out)
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	routes, err := r.db.Query(`
		SELECT bot, router, SUM(requests) FROM ai_bot_visits WHERE day BETWEEN ? AND ?
		GROUP BY bot, router ORDER BY SUM(requests) DESC, router`, f, t)
	if err != nil {
		return nil, err
	}
	defer routes.Close()
	for routes.Next() {
		var bot string
		var k domain.KeyCount
		if err := routes.Scan(&bot, &k.Value, &k.Requests); err != nil {
			return nil, err
		}
		s := &out[index[bot]]
		s.RequestsByRoute = append(s.RequestsByRoute, k)
	}
	return out, routes.Err()
}

// AIBotClaims returns the bots each of ips claimed to be. An address confirmed once in the
// period counts as confirmed, because the lists change.
func (r *SQLiteRepository) AIBotClaims(from, to time.Time, ips []string) (map[string][]domain.AIBotClaim, error) {
	out := map[string][]domain.AIBotClaim{}
	if len(ips) == 0 {
		return out, nil
	}
	args := []any{string(domain.AIBotConfirmed), string(domain.AIBotConfirmed), from.UTC().Format(dayLayout), to.UTC().Format(dayLayout)}
	for _, ip := range ips {
		args = append(args, ip)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	rows, err := r.db.Query(`
		SELECT ip, bot, CASE WHEN MAX(ip_check = ?) THEN ? ELSE MAX(ip_check) END
		FROM ai_bot_visits WHERE day BETWEEN ? AND ? AND ip IN (`+placeholders(len(ips))+`)
		GROUP BY ip, bot ORDER BY ip, SUM(requests) DESC, bot`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var ip, check string
		var c domain.AIBotClaim
		if err := rows.Scan(&ip, &c.Bot, &check); err != nil {
			return nil, err
		}
		c.Check = domain.AIBotCheck(check)
		out[ip] = append(out[ip], c)
	}
	return out, rows.Err()
}

// placeholders returns n comma-separated "?"; n must be at least 1.
func placeholders(n int) string { return strings.Repeat("?,", n-1) + "?" }
