package api

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/janus-project/janus/domain"
)

const (
	trapDays     = 30
	maxTrapItems = 100
)

// TrapVisitDTO is what one address did on one trap during one UTC day.
type TrapVisitDTO struct {
	Day          string     `json:"day"`
	IP           string     `json:"ip"`
	Host         string     `json:"host"`
	Path         string     `json:"path"`
	UserAgent    string     `json:"user_agent"`
	Visits       int        `json:"visits"`
	LastSeen     time.Time  `json:"last_seen"`
	SolvedAt     *time.Time `json:"solved_at,omitempty"` // when it followed the instruction
	SolveSeconds float64    `json:"solve_seconds,omitempty"`
	OpenedBy     string     `json:"opened_by,omitempty"` // another address that used its code
	Cloudflare   bool       `json:"cloudflare"`          // the visitor is behind the proxy
}

// handleTrap returns the latest visits to the traps, those that followed the instruction first.
func (s *Server) handleTrap(w http.ResponseWriter, _ *http.Request) {
	if s.Traps == nil {
		writeError(w, http.StatusServiceUnavailable, "the trap requires JANUS_DB_PATH and JANUS_SHIELD_PATH to be set")
		return
	}
	visits, err := s.Traps.Visits(trapDays, maxTrapItems)
	if err != nil {
		slog.Error("read trap visits", "err", err)
		writeError(w, http.StatusInternalServerError, "could not read the visits")
		return
	}
	items := make([]TrapVisitDTO, 0, len(visits))
	for _, v := range visits {
		item := TrapVisitDTO{
			Day: v.Day.Format(domain.DayLayout), IP: v.IP, Host: v.Host, Path: v.Path, UserAgent: v.UserAgent,
			Visits: v.Visits, LastSeen: v.LastSeen, OpenedBy: v.OpenedBy, Cloudflare: domain.IsCloudflareIP(v.IP),
		}
		if !v.SolvedAt.IsZero() {
			item.SolvedAt, item.SolveSeconds = &v.SolvedAt, v.SolveTime.Seconds()
		}
		items = append(items, item)
	}
	writeJSON(w, 0, map[string]any{"days": trapDays, "items": items})
}
