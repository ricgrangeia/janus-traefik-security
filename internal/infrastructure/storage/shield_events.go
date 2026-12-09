package storage

import (
	"time"

	"github.com/janus-project/janus/domain"
)

var _ domain.ShieldEventRepository = (*SQLiteRepository)(nil)

// AddShieldEvent stores one Shield block or unblock, with the IP in canonical form when it parses.
func (r *SQLiteRepository) AddShieldEvent(e domain.ShieldEvent) error {
	if ip, ok := domain.ParseIPAddress(e.IP); ok {
		e.IP = ip
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	_, err := r.db.Exec(`INSERT INTO shield_events (ip, action, origin, duration_min, at) VALUES (?, ?, ?, ?, ?)`,
		e.IP, string(e.Action), string(e.Origin), e.DurationMin, e.At.UTC().Format(lastSeenLayout))
	return err
}

// ShieldEvents returns the events of ip at or after from, newest first, at most limit.
func (r *SQLiteRepository) ShieldEvents(ip string, from time.Time, limit int) ([]domain.ShieldEvent, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	rows, err := r.db.Query(`
		SELECT ip, action, origin, duration_min, at
		FROM shield_events
		WHERE ip = ? AND at >= ?
		ORDER BY at DESC, id DESC
		LIMIT ?`, ip, from.UTC().Format(lastSeenLayout), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []domain.ShieldEvent{}
	for rows.Next() {
		var (
			e                  domain.ShieldEvent
			action, origin, at string
		)
		if err := rows.Scan(&e.IP, &action, &origin, &e.DurationMin, &at); err != nil {
			return nil, err
		}
		e.Action, e.Origin = domain.ShieldAction(action), domain.ShieldOrigin(origin)
		if e.At, err = time.Parse(lastSeenLayout, at); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
