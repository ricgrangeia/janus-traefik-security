package storage

import (
	"time"

	"github.com/janus-project/janus/domain"
)

var _ domain.TrapRepository = (*SQLiteRepository)(nil)

// maxTrapRowsPerDay stops an attacker with many addresses from filling the disk.
const maxTrapRowsPerDay = 5000

// AddTrapVisit counts one view of the page.
func (r *SQLiteRepository) AddTrapVisit(v domain.TrapVisit) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.ensureTrapRow(v); err != nil {
		return err
	}
	_, err := r.db.Exec(`UPDATE trap_visits SET visits = visits + 1, last_seen = ?,
			user_agent = CASE WHEN solved_at = '' THEN ? ELSE user_agent END
		WHERE day = ? AND ip = ? AND host = ? AND path = ?`,
		v.LastSeen.UTC().Format(lastSeenLayout), v.UserAgent, v.Day.UTC().Format(dayLayout), v.IP, v.Host, v.Path)
	return err
}

// AddTrapSolution stores that v.IP followed the instruction, keeping its first time.
func (r *SQLiteRepository) AddTrapSolution(v domain.TrapVisit) (first bool, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	day := v.Day.UTC().Format(dayLayout)
	var solved int
	if err := r.db.QueryRow(`SELECT COUNT(*) FROM trap_visits WHERE day = ? AND ip = ? AND solved_at <> ''`, day, v.IP).Scan(&solved); err != nil {
		return false, err
	}
	if err := r.ensureTrapRow(v); err != nil {
		return false, err
	}
	_, err = r.db.Exec(`UPDATE trap_visits SET solved_at = ?, solve_ms = ?, user_agent = ?, last_seen = ?
		WHERE day = ? AND ip = ? AND host = ? AND path = ? AND solved_at = ''`,
		v.SolvedAt.UTC().Format(lastSeenLayout), v.SolveTime.Milliseconds(), v.UserAgent, v.LastSeen.UTC().Format(lastSeenLayout),
		day, v.IP, v.Host, v.Path)
	return solved == 0, err
}

// AddTrapSharedCode stores that v.OpenedBy used the code given to v.IP.
func (r *SQLiteRepository) AddTrapSharedCode(v domain.TrapVisit) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.ensureTrapRow(v); err != nil {
		return err
	}
	_, err := r.db.Exec(`UPDATE trap_visits SET opened_by = ? WHERE day = ? AND ip = ? AND host = ? AND path = ?`,
		v.OpenedBy, v.Day.UTC().Format(dayLayout), v.IP, v.Host, v.Path)
	return err
}

// ensureTrapRow creates the row of v unless the day is full. Caller must hold r.mu.
func (r *SQLiteRepository) ensureTrapRow(v domain.TrapVisit) error {
	day := v.Day.UTC().Format(dayLayout)
	_, err := r.db.Exec(`INSERT OR IGNORE INTO trap_visits (day, ip, host, path, last_seen)
		SELECT ?, ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM trap_visits WHERE day = ?) < ?`,
		day, v.IP, v.Host, v.Path, v.LastSeen.UTC().Format(lastSeenLayout), day, maxTrapRowsPerDay)
	return err
}

// TrapVisits returns the visits since from, those that followed the instruction first.
func (r *SQLiteRepository) TrapVisits(from time.Time, limit int) ([]domain.TrapVisit, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rows, err := r.db.Query(`
		SELECT day, ip, host, path, user_agent, visits, last_seen, solved_at, solve_ms, opened_by
		FROM trap_visits WHERE day >= ?
		ORDER BY solved_at DESC, opened_by <> '' DESC, last_seen DESC, ip
		LIMIT ?`, from.UTC().Format(dayLayout), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []domain.TrapVisit{}
	for rows.Next() {
		var (
			v                     domain.TrapVisit
			day, lastSeen, solved string
			ms                    int64
		)
		if err := rows.Scan(&day, &v.IP, &v.Host, &v.Path, &v.UserAgent, &v.Visits, &lastSeen, &solved, &ms, &v.OpenedBy); err != nil {
			return nil, err
		}
		if v.Day, err = time.Parse(dayLayout, day); err != nil {
			return nil, err
		}
		if v.LastSeen, err = time.Parse(lastSeenLayout, lastSeen); err != nil {
			return nil, err
		}
		if solved != "" {
			if v.SolvedAt, err = time.Parse(lastSeenLayout, solved); err != nil {
				return nil, err
			}
			v.SolveTime = time.Duration(ms) * time.Millisecond
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// PurgeTrapVisits removes the days before the given one.
func (r *SQLiteRepository) PurgeTrapVisits(before time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, err := r.db.Exec(`DELETE FROM trap_visits WHERE day < ?`, before.UTC().Format(dayLayout))
	return err
}
