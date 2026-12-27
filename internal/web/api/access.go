package api

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"

	"github.com/janus-project/janus/domain"
)

// ── /api/v1/access ────────────────────────────────────────────────────────

func (s *Server) handleAccess(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.AccessQuery == nil {
		writeError(w, http.StatusServiceUnavailable, "access list requires JANUS_DB_PATH")
		return
	}
	period, q, err := parseAccessParams(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	page, err := s.AccessQuery.List(period, q)
	switch {
	case errors.Is(err, domain.ErrInvalidAccessQuery):
		writeError(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		slog.Warn("access list failed", "err", err)
		writeError(w, http.StatusInternalServerError, "access list unavailable")
		return
	}
	writeJSON(w, 0, ToAccessPageDTO(page))
}

func invalidParam(name string) error {
	return fmt.Errorf("invalid %s", name)
}

// parseAccessParams reads the access list query string. Omitted values take
// their defaults; country, verdict and ai_bot empty mean "all".
func parseAccessParams(v url.Values) (domain.AccessPeriod, domain.AccessQuery, error) {
	q := domain.AccessQuery{
		Sort:     domain.AccessSortRequests,
		Order:    domain.SortDesc,
		Page:     1,
		PageSize: domain.DefaultAccessPageSize,
	}
	period, err := parseAccessPeriod(v, domain.AccessPeriodToday)
	if err != nil {
		return 0, q, err
	}
	var ok bool
	if s := v.Get("country"); s != "" {
		if q.Country, ok = domain.ParseCountryCode(s); !ok {
			return 0, q, invalidParam("country")
		}
	}
	if s := v.Get("verdict"); s != "" {
		// Without the ok check an unknown value would silently become UNKNOWN.
		if q.Verdict, ok = domain.ParseVerdict(s); !ok {
			return 0, q, invalidParam("verdict")
		}
	}
	if s := v.Get("ai_bot"); s != "" {
		if q.AIBot, ok = domain.ParseAIBotFilter(s); !ok {
			return 0, q, invalidParam("ai_bot")
		}
	}
	if s := v.Get("sort"); s != "" {
		if q.Sort, ok = domain.ParseAccessSortField(s); !ok {
			return 0, q, invalidParam("sort")
		}
	}
	if s := v.Get("order"); s != "" {
		if q.Order, ok = domain.ParseSortOrder(s); !ok {
			return 0, q, invalidParam("order")
		}
	}
	if s := v.Get("page"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 {
			return 0, q, invalidParam("page")
		}
		q.Page = n
	}
	if s := v.Get("page_size"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > domain.MaxAccessPageSize {
			return 0, q, invalidParam("page_size")
		}
		q.PageSize = n
	}
	return period, q, nil
}

// parseAccessPeriod reads days; omitted means def.
func parseAccessPeriod(v url.Values, def domain.AccessPeriod) (domain.AccessPeriod, error) {
	s := v.Get("days")
	if s == "" {
		return def, nil
	}
	period, ok := domain.ParseAccessPeriod(s)
	if !ok {
		return 0, invalidParam("days")
	}
	return period, nil
}
