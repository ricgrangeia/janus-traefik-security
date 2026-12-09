package storage

import (
	"database/sql"
	"fmt"
	"time"

	"github.com/janus-project/janus/domain"
)

var (
	_ domain.DailyDigestReader = (*SQLiteRepository)(nil)
	_ domain.DailyDigestLog    = (*SQLiteRepository)(nil)
)

// DailyDigest returns the summary of one UTC day, with the same numbers the access list
// and map show for that day, and the IPs the Shield blocked during it.
func (r *SQLiteRepository) DailyDigest(day time.Time, topN, maxBlocked int) (domain.DailyDigest, error) {
	switch {
	case topN < 1:
		return domain.DailyDigest{}, fmt.Errorf("%w: top %d", domain.ErrInvalidAccessQuery, topN)
	case maxBlocked < 1:
		return domain.DailyDigest{}, fmt.Errorf("%w: max blocked %d", domain.ErrInvalidAccessQuery, maxBlocked)
	}
	day = domain.DayOf(day)
	args := periodArgs(day, day)
	d := domain.DailyDigest{Day: day}

	r.mu.Lock()
	defer r.mu.Unlock()

	if err := r.digestTotals(&d, args); err != nil {
		return domain.DailyDigest{}, err
	}
	countries, err := r.queryCountries(maliciousFilterSQL(), append(append([]any{}, args...), maliciousArgs()...))
	if err != nil {
		return domain.DailyDigest{}, err
	}
	d.TopCountries = countries[:min(topN, len(countries))]
	if d.TopIPs, err = r.topMaliciousIPs(args, topN); err != nil {
		return domain.DailyDigest{}, err
	}
	if err := r.digestBlocked(&d, maxBlocked); err != nil {
		return domain.DailyDigest{}, err
	}
	return d, nil
}

// digestTotals fills the IP, request and per-verdict counts. The caller holds r.mu.
func (r *SQLiteRepository) digestTotals(d *domain.DailyDigest, args []any) error {
	rows, err := r.db.Query(accessSummaryCTE+"SELECT verdict, COUNT(*), SUM(requests) FROM summary GROUP BY verdict", args...)
	if err != nil {
		return err
	}
	defer rows.Close()

	d.IPsByVerdict = map[domain.Verdict]int{}
	for rows.Next() {
		var (
			verdict   string
			ips, reqs int
		)
		if err := rows.Scan(&verdict, &ips, &reqs); err != nil {
			return err
		}
		v, _ := domain.ParseVerdict(verdict)
		d.IPsByVerdict[v] += ips
		d.IPs += ips
		d.Requests += reqs
	}
	return rows.Err()
}

// topMaliciousIPs returns the limit malicious IPs with most requests. The caller holds r.mu.
func (r *SQLiteRepository) topMaliciousIPs(args []any, limit int) ([]domain.IPAccessSummary, error) {
	q := accessSummaryCTE + accessColumnsSQL + " WHERE 1 = 1" + maliciousFilterSQL() + " ORDER BY requests DESC, ip ASC LIMIT ?"
	rows, err := r.db.Query(q, append(append(append([]any{}, args...), maliciousArgs()...), limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []domain.IPAccessSummary{}
	for rows.Next() {
		s, err := scanAccessSummary(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// digestBlocked fills the IPs blocked during d.Day, first blocked first. Event times are
// stored as UTC text in lastSeenLayout, so [day, day+1) compares correctly as text.
// The caller holds r.mu.
func (r *SQLiteRepository) digestBlocked(d *domain.DailyDigest, limit int) error {
	from := d.Day.Format(lastSeenLayout)
	to := d.Day.AddDate(0, 0, 1).Format(lastSeenLayout)
	action := string(domain.ShieldActionBlock)

	if err := r.db.QueryRow(`SELECT COUNT(DISTINCT ip) FROM shield_events WHERE action = ? AND at >= ? AND at < ?`,
		action, from, to).Scan(&d.BlockedTotal); err != nil {
		return err
	}
	rows, err := r.db.Query(`
		SELECT ip FROM shield_events WHERE action = ? AND at >= ? AND at < ?
		GROUP BY ip ORDER BY MIN(at), ip LIMIT ?`, action, from, to, limit)
	if err != nil {
		return err
	}
	defer rows.Close()

	d.BlockedIPs = []string{}
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return err
		}
		d.BlockedIPs = append(d.BlockedIPs, ip)
	}
	return rows.Err()
}

// LastDigestDay returns the most recent day whose digest was sent; sent is false if none was.
func (r *SQLiteRepository) LastDigestDay() (time.Time, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	var day sql.NullString
	if err := r.db.QueryRow(`SELECT MAX(day) FROM daily_digests`).Scan(&day); err != nil {
		return time.Time{}, false, err
	}
	if !day.Valid {
		return time.Time{}, false, nil
	}
	t, err := time.Parse(dayLayout, day.String)
	if err != nil {
		return time.Time{}, false, err
	}
	return t, true, nil
}

// MarkDigestSent records that the digest of day was sent at at. Marking a day twice is a no-op.
func (r *SQLiteRepository) MarkDigestSent(day, at time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	_, err := r.db.Exec(`INSERT OR IGNORE INTO daily_digests (day, sent_at) VALUES (?, ?)`,
		day.UTC().Format(dayLayout), at.UTC().Format(lastSeenLayout))
	return err
}
