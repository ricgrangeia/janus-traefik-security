package api

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/janus-project/janus/domain"
)

// ── /api/v1/access/ip/{ip} ────────────────────────────────────────────────

func (s *Server) handleIPHistory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.IPHistory == nil {
		writeError(w, http.StatusServiceUnavailable, "IP history requires JANUS_DB_PATH")
		return
	}
	ip, ok := domain.ParseIPAddress(r.PathValue("ip"))
	if !ok {
		writeError(w, http.StatusBadRequest, invalidParam("ip").Error())
		return
	}
	period, err := parseAccessPeriod(r.URL.Query(), domain.AccessPeriodQuarter)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sheet, err := s.IPHistory.Sheet(ip, period)
	switch {
	case errors.Is(err, domain.ErrIPHistoryNotFound):
		writeError(w, http.StatusNotFound, err.Error())
		return
	case errors.Is(err, domain.ErrInvalidAccessQuery):
		writeError(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		slog.Warn("IP history failed", "ip", ip, "err", err)
		writeError(w, http.StatusInternalServerError, "IP history unavailable")
		return
	}
	writeJSON(w, 0, ToIPSheetDTO(sheet))
}
