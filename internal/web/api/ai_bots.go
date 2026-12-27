package api

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/janus-project/janus/domain"
)

// AIBotClaimDTO is a bot that an IP claims to be in its user agent.
type AIBotClaimDTO struct {
	Name    string `json:"name"`
	Company string `json:"company"`
	Kind    string `json:"kind"`  // training, search or user
	Check   string `json:"check"` // confirmed, not_listed, or empty when it cannot be checked
}

// AIBotDTO is what everyone who claimed to be one bot did in the period.
type AIBotDTO struct {
	Name      string        `json:"name"`
	Company   string        `json:"company"`
	Kind      string        `json:"kind"`
	IPs       int           `json:"ips"`
	Requests  int           `json:"requests"`
	Refused   int           `json:"refused"`    // 403 because of the options of the site
	Confirmed int           `json:"confirmed"`  // requests from addresses the company publishes
	NotListed int           `json:"not_listed"` // requests from other addresses
	Routers   []KeyCountDTO `json:"routers"`
	LastSeen  time.Time     `json:"last_seen"`
}

// handleAIBots returns the declared AI bots of the period.
func (s *Server) handleAIBots(w http.ResponseWriter, r *http.Request) {
	if s.AIBots == nil {
		writeError(w, http.StatusServiceUnavailable, "the list of AI bots requires JANUS_DB_PATH")
		return
	}
	period, err := parseAccessPeriod(r.URL.Query(), domain.AccessPeriodToday)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	bots, err := s.AIBots.Summaries(period)
	if err != nil {
		slog.Error("read declared AI bots", "err", err)
		writeError(w, http.StatusInternalServerError, "could not read the AI bots")
		return
	}
	items := make([]AIBotDTO, 0, len(bots))
	for _, b := range bots {
		known, _ := domain.AIBotByName(b.Bot) // empty for a bot removed from the list
		items = append(items, AIBotDTO{
			Name: b.Bot, Company: known.Company, Kind: string(known.Kind), IPs: b.IPs, Requests: b.Requests,
			Refused: b.Refused, Confirmed: b.Confirmed, NotListed: b.NotListed, Routers: toKeyCountDTOs(b.RequestsByRoute), LastSeen: b.LastSeen,
		})
	}
	writeJSON(w, 0, map[string]any{"items": items})
}

func toAIBotClaimDTOs(claims []domain.AIBotClaim) []AIBotClaimDTO {
	out := make([]AIBotClaimDTO, 0, len(claims))
	for _, c := range claims {
		known, _ := domain.AIBotByName(c.Bot)
		out = append(out, AIBotClaimDTO{Name: c.Bot, Company: known.Company, Kind: string(known.Kind), Check: string(c.Check)})
	}
	return out
}
