package api

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/janus-project/janus/domain"
	"github.com/janus-project/janus/internal/app"
)

const maxSiteBody = 64 << 10 // bytes

// handleSite reads (GET ?router=) or replaces (PUT) the options of the site of a router.
func (s *Server) handleSite(w http.ResponseWriter, r *http.Request) {
	if s.Sites == nil {
		writeError(w, http.StatusServiceUnavailable, "site options require JANUS_DB_PATH to be set")
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.writeSite(w, r.URL.Query().Get("router"), "")
	case http.MethodPut:
		s.saveSite(w, r)
	default:
		w.Header().Set("Allow", "GET, PUT")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) saveSite(w http.ResponseWriter, r *http.Request) {
	var body SiteOptionsDTO
	dec := json.NewDecoder(io.LimitReader(r.Body, maxSiteBody))
	dec.DisallowUnknownFields() // a misspelt field would silently open the site
	if err := dec.Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	options, err := domain.SiteOptions{
		Login:      domain.LoginKind(body.Login),
		RateLimit:  domain.RateLevel(body.RateLimit),
		AllowedIPs: body.AllowedIPs,
		TrapPath:   body.TrapPath,
		BlockBots:  body.BlockAIBots,
	}.Normalized()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	syncErr, err := s.Sites.Save(body.Router, options)
	if err != nil {
		writeSiteError(w, err)
		return
	}
	slog.Info("site options changed", "router", body.Router, "login", options.Login,
		"rate_limit", options.RateLimit, "allowed_ips", len(options.AllowedIPs), "trap_path", options.TrapPath, "block_ai_bots", options.BlockBots)
	warning := ""
	if syncErr != nil {
		slog.Warn("site rules not updated", "err", syncErr)
		warning = "Saved, but the Traefik file could not be updated yet: " + syncErr.Error()
	}
	s.writeSite(w, body.Router, warning)
}

func (s *Server) writeSite(w http.ResponseWriter, router, warning string) {
	site, err := s.Sites.Site(router)
	if err != nil {
		writeSiteError(w, err)
		return
	}
	writeJSON(w, 0, ToSiteDTO(router, site, warning))
}

func writeSiteError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, app.ErrUnknownRouter):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, domain.ErrTraefikUnreachable), errors.Is(err, domain.ErrTraefikBadData):
		writeError(w, http.StatusBadGateway, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}

// ToSiteDTO converts a site; router is the one it was asked for.
func ToSiteDTO(router string, s app.SiteState, warning string) SiteDTO {
	dto := SiteDTO{
		SiteOptionsDTO: SiteOptionsDTO{
			Router:     router,
			Login:      string(s.Options.Login),
			RateLimit:  string(s.Options.RateLimit),
			AllowedIPs: append([]string{}, s.Options.AllowedIPs...),
			TrapPath:   s.Options.TrapPath,

			BlockAIBots: append([]domain.AIBotKind{}, s.Options.BlockBots...),
		},
		Site:     s.Keys,
		HasRules: s.Options.HasRules(),
		Active:   s.Active,
		Warning:  warning,

		TrapActive: s.TrapActive,
		BotsActive: s.BotsActive,

		HasDomain: s.HasDomain(),
		Uncovered: append([]string{}, s.Uncovered...),
	}
	for _, r := range s.Routers {
		dto.Routers = append(dto.Routers, r.Name)
		if !dto.HasDomain {
			dto.Rule = r.Rule
		}
	}
	return dto
}
