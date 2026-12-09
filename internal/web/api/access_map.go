package api

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/janus-project/janus/domain"
)

// ── /api/v1/access/map ────────────────────────────────────────────────────

func (s *Server) handleAccessMap(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.AccessMap == nil {
		writeError(w, http.StatusServiceUnavailable, "access map requires JANUS_DB_PATH")
		return
	}
	period, err := parseAccessPeriod(r.URL.Query(), domain.AccessPeriodToday)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	m, err := s.AccessMap.Map(period)
	switch {
	case errors.Is(err, domain.ErrInvalidAccessQuery):
		writeError(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		slog.Warn("access map failed", "err", err)
		writeError(w, http.StatusInternalServerError, "access map unavailable")
		return
	}
	writeJSON(w, 0, ToAccessMapDTO(m))
}
