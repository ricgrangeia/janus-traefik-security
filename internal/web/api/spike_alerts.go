package api

import (
	"log/slog"
	"net/http"
)

// ── /api/v1/access/alerts ─────────────────────────────────────────────────

func (s *Server) handleSpikeAlerts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.SpikeAlerts == nil {
		writeError(w, http.StatusServiceUnavailable, "spike alerts are disabled (need JANUS_DB_PATH and JANUS_ACCESS_LOG_PATH)")
		return
	}
	list, err := s.SpikeAlerts.Recent()
	if err != nil {
		slog.Warn("spike alerts failed", "err", err)
		writeError(w, http.StatusInternalServerError, "spike alerts unavailable")
		return
	}
	writeJSON(w, 0, ToSpikeAlertsDTO(list))
}
