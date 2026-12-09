package storage

import (
	"fmt"
	"time"

	"github.com/janus-project/janus/domain"
)

var _ domain.IPHistoryReader = (*SQLiteRepository)(nil)

const ipHistoryDaysSQL = `
	SELECT day, requests, count_4xx, count_5xx, verdict, verdict_source,
	       country_code, country_name, city, latitude, longitude, asn, asn_org
	FROM ip_daily_access
	WHERE ip = ? AND day BETWEEN ? AND ?
	ORDER BY day ASC`

// Ties are broken by value so the result is deterministic.
const ipHistoryTopDetailsSQL = `
	SELECT value, SUM(requests)
	FROM ip_daily_details
	WHERE ip = ? AND kind = ? AND day BETWEEN ? AND ?
	GROUP BY value
	ORDER BY SUM(requests) DESC, value ASC
	LIMIT ?`

// IPHistory returns the days of ip between from and to (UTC days, inclusive) and its topN paths and user agents.
func (r *SQLiteRepository) IPHistory(ip string, from, to time.Time, topN int) (domain.IPHistory, error) {
	if from.After(to) {
		return domain.IPHistory{}, fmt.Errorf("%w: from is after to", domain.ErrInvalidAccessQuery)
	}
	if topN < 1 {
		return domain.IPHistory{}, fmt.Errorf("%w: topN must be at least 1", domain.ErrInvalidAccessQuery)
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	f, t := from.UTC().Format(dayLayout), to.UTC().Format(dayLayout)
	h := domain.IPHistory{IP: ip}
	var err error
	if h.Days, h.Location, err = r.historyDays(ip, f, t); err != nil {
		return domain.IPHistory{}, err
	}
	if h.TopPaths, err = r.topDetails(ip, domain.AccessDetailPath, f, t, topN); err != nil {
		return domain.IPHistory{}, err
	}
	if h.TopUserAgents, err = r.topDetails(ip, domain.AccessDetailUserAgent, f, t, topN); err != nil {
		return domain.IPHistory{}, err
	}
	return h, nil
}

// historyDays reads the days of ip, oldest first, and the location of the most recent one.
func (r *SQLiteRepository) historyDays(ip, from, to string) ([]domain.IPDayHistory, domain.IPLocation, error) {
	rows, err := r.db.Query(ipHistoryDaysSQL, ip, from, to)
	if err != nil {
		return nil, domain.IPLocation{}, err
	}
	defer rows.Close()

	days := []domain.IPDayHistory{}
	var loc domain.IPLocation
	for rows.Next() {
		var (
			d                    domain.IPDayHistory
			day, verdict, source string
		)
		if err := rows.Scan(&day, &d.Requests, &d.Count4xx, &d.Count5xx, &verdict, &source,
			&loc.CountryCode, &loc.CountryName, &loc.City, &loc.Latitude, &loc.Longitude, &loc.ASN, &loc.ASNOrg); err != nil {
			return nil, domain.IPLocation{}, err
		}
		// An unknown stored value reads as UNKNOWN, as in scanDailyAccess.
		d.Classification.Verdict, _ = domain.ParseVerdict(verdict)
		d.Classification.Source = domain.VerdictSource(source)
		if d.Day, err = time.Parse(dayLayout, day); err != nil {
			return nil, domain.IPLocation{}, err
		}
		days = append(days, d)
	}
	return days, loc, rows.Err()
}

// topDetails returns the n values of kind with most requests of ip between from and to.
func (r *SQLiteRepository) topDetails(ip string, kind domain.AccessDetailKind, from, to string, n int) ([]domain.KeyCount, error) {
	rows, err := r.db.Query(ipHistoryTopDetailsSQL, ip, string(kind), from, to, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []domain.KeyCount{}
	for rows.Next() {
		var kc domain.KeyCount
		if err := rows.Scan(&kc.Value, &kc.Requests); err != nil {
			return nil, err
		}
		out = append(out, kc)
	}
	return out, rows.Err()
}
