package storage

import (
	"fmt"
	"strings"
	"time"

	"github.com/janus-project/janus/domain"
)

var (
	_ domain.HourlyTrafficRepository = (*SQLiteRepository)(nil)
	_ domain.HourlyTrafficReader     = (*SQLiteRepository)(nil)
	_ domain.SpikeAlertRepository    = (*SQLiteRepository)(nil)
)

// The label of the first insertion of the hour is kept, as the geo columns of ip_daily_access.
const addHourlyTrafficSQL = `
	INSERT INTO traffic_hourly (hour, dimension, key, label, requests)
	VALUES (?, ?, ?, ?, ?)
	ON CONFLICT(hour, dimension, key) DO UPDATE SET
		requests = requests + excluded.requests`

// hourlyComparisonSQL takes the baseline hour placeholders (%s) and then the current hour.
const hourlyComparisonSQL = `
	SELECT c.dimension, c.key, c.label, c.requests, COALESCE(SUM(b.requests), 0)
	FROM traffic_hourly c
	LEFT JOIN traffic_hourly b
	       ON b.dimension = c.dimension AND b.key = c.key AND b.hour IN (%s)
	WHERE c.hour = ?
	GROUP BY c.dimension, c.key, c.label, c.requests
	ORDER BY c.dimension, c.key`

// AddHourlyTraffic sums the requests of rows into the stored (hour, dimension, key) rows in one transaction.
func (r *SQLiteRepository) AddHourlyTraffic(rows []domain.HourlyTraffic) error {
	if len(rows) == 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	tx, err := r.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	stmt, err := tx.Prepare(addHourlyTrafficSQL)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, row := range rows {
		if _, err := stmt.Exec(utcText(row.Hour), string(row.Dimension), row.Key, row.Label, row.Requests); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PurgeHourlyTrafficBefore deletes the hourly rows older than hour and returns how many were removed.
func (r *SQLiteRepository) PurgeHourlyTrafficBefore(hour time.Time) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	res, err := r.db.Exec(`DELETE FROM traffic_hourly WHERE hour < ?`, utcText(hour))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// HourlyComparison returns each country and operator with traffic in hour, with its total
// in the same hour of the baselineDays previous days.
func (r *SQLiteRepository) HourlyComparison(hour time.Time, baselineDays int) ([]domain.HourlyComparison, error) {
	if baselineDays < 1 {
		return nil, fmt.Errorf("%w: baseline days %d", domain.ErrInvalidAccessQuery, baselineDays)
	}
	args := make([]any, 0, baselineDays+1)
	for i := 1; i <= baselineDays; i++ {
		args = append(args, utcText(hour.AddDate(0, 0, -i)))
	}
	args = append(args, utcText(hour))
	placeholders := strings.TrimSuffix(strings.Repeat("?,", baselineDays), ",")

	r.mu.Lock()
	defer r.mu.Unlock()

	rows, err := r.db.Query(fmt.Sprintf(hourlyComparisonSQL, placeholders), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.HourlyComparison
	for rows.Next() {
		var c domain.HourlyComparison
		var dim string
		if err := rows.Scan(&dim, &c.Key, &c.Label, &c.Requests, &c.BaselineTotal); err != nil {
			return nil, err
		}
		d, ok := domain.ParseTrafficDimension(dim)
		if !ok {
			return nil, fmt.Errorf("traffic_hourly: unknown dimension %q", dim)
		}
		c.Dimension = d
		out = append(out, c)
	}
	return out, rows.Err()
}

// AddSpikeAlert stores one spike alert.
func (r *SQLiteRepository) AddSpikeAlert(a domain.SpikeAlert) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	_, err := r.db.Exec(`
		INSERT INTO spike_alerts (dimension, key, label, hour, requests, baseline, at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		string(a.Dimension), a.Key, a.Label, utcText(a.Hour), a.Requests, a.Baseline, utcText(a.At))
	return err
}

// SpikeAlertsSince returns the alerts raised at or after since, newest first.
func (r *SQLiteRepository) SpikeAlertsSince(since time.Time) ([]domain.SpikeAlert, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	rows, err := r.db.Query(`
		SELECT dimension, key, label, hour, requests, baseline, at
		FROM spike_alerts
		WHERE at >= ?
		ORDER BY at DESC, id DESC`, utcText(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []domain.SpikeAlert{}
	for rows.Next() {
		var a domain.SpikeAlert
		var dim, hour, at string
		if err := rows.Scan(&dim, &a.Key, &a.Label, &hour, &a.Requests, &a.Baseline, &at); err != nil {
			return nil, err
		}
		d, ok := domain.ParseTrafficDimension(dim)
		if !ok {
			return nil, fmt.Errorf("spike_alerts: unknown dimension %q", dim)
		}
		a.Dimension = d
		if a.Hour, err = time.Parse(lastSeenLayout, hour); err != nil {
			return nil, err
		}
		if a.At, err = time.Parse(lastSeenLayout, at); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// PurgeSpikeAlertsBefore deletes the alerts raised before t and returns how many were removed.
func (r *SQLiteRepository) PurgeSpikeAlertsBefore(t time.Time) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	res, err := r.db.Exec(`DELETE FROM spike_alerts WHERE at < ?`, utcText(t))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// utcText is the stored UTC text of t (an hour or an alert time); it compares chronologically as text.
func utcText(t time.Time) string {
	return t.UTC().Format(lastSeenLayout)
}
