package api

import (
	"github.com/janus-project/janus/domain"
	"github.com/janus-project/janus/internal/app"
	traefikinfra "github.com/janus-project/janus/internal/infrastructure/traefik"
)

func ToRouterAuditDTOs(audits []domain.RouterAudit) []RouterAuditDTO {
	out := make([]RouterAuditDTO, 0, len(audits))
	for _, a := range audits {
		dto := RouterAuditDTO{
			RouterName:  a.Router.Name,
			Rule:        a.Router.Rule,
			Provider:    a.Router.Provider,
			Score:       a.Score,
			IsRedirect:  a.Router.IsRedirect,
			Login:       string(a.Router.Login),
			AIReasoning: a.AIReasoning,
			Issues:      make([]IssueDTO, 0, len(a.Issues)),
		}
		if !a.IsClean() && !a.Router.IsRedirect {
			dto.RemediationSnippet = app.FormatDockerLabels(a.Router, a.Issues)
		}
		for _, pv := range a.PolicyViolations {
			missing := make([]string, len(pv.Missing))
			for i, m := range pv.Missing {
				missing[i] = string(m)
			}
			dto.PolicyViolations = append(dto.PolicyViolations, PolicyViolationDTO{
				PolicyName: pv.PolicyName,
				Pattern:    pv.Pattern,
				Missing:    missing,
			})
		}
		for _, issue := range a.Issues {
			dto.Issues = append(dto.Issues, IssueDTO{
				Code:        issue.Code,
				Description: issue.Description,
				Severity:    issue.Severity.String(),
				AIReasoning: issue.AIReasoning,
			})
		}
		out = append(out, dto)
	}
	return out
}

func ToPulseAlertDTOs(alerts []domain.PulseAlert) []PulseAlertDTO {
	out := make([]PulseAlertDTO, 0, len(alerts))
	for _, a := range alerts {
		out = append(out, PulseAlertDTO{
			ServiceName: a.ServiceName,
			Total:       a.Total,
			Count4xx:    a.Count4xx,
			Count5xx:    a.Count5xx,
			ErrorRate:   a.ErrorRate,
		})
	}
	return out
}

func ToOverviewDTO(ov *traefikinfra.OverviewDTO) *OverviewDTO {
	return &OverviewDTO{
		HTTP: HTTPStatsDTO{
			Routers:     EntityStatsDTO{Total: ov.HTTP.Routers.Total, Warnings: ov.HTTP.Routers.Warnings, Errors: ov.HTTP.Routers.Errors},
			Services:    EntityStatsDTO{Total: ov.HTTP.Services.Total, Warnings: ov.HTTP.Services.Warnings, Errors: ov.HTTP.Services.Errors},
			Middlewares: EntityStatsDTO{Total: ov.HTTP.Middlewares.Total, Warnings: ov.HTTP.Middlewares.Warnings, Errors: ov.HTTP.Middlewares.Errors},
		},
		Providers: ov.Providers,
	}
}

func ToAIInsightsDTO(ai *domain.AIInsights) *AIInsightsDTO {
	dto := &AIInsightsDTO{
		Thought:          ai.Thought,
		Summary:          ai.Summary,
		Severity:         ai.Severity,
		Correlations:     ai.Correlations,
		PromptTokens:     ai.PromptTokens,
		CompletionTokens: ai.CompletionTokens,
		TokensUsed:       ai.TokensUsed,
		LatencyMs:        ai.LatencyMs,
		GeneratedAt:      ai.GeneratedAt,
		Fallback:         ai.Fallback,
	}
	if len(ai.RouterInsights) > 0 {
		dto.RouterInsights = make(map[string]RouterInsightDTO, len(ai.RouterInsights))
		for name, ri := range ai.RouterInsights {
			dto.RouterInsights[name] = RouterInsightDTO{
				Analysis:      ri.Analysis,
				AttackSurface: ri.AttackSurface,
				Severity:      ri.Severity,
				Remediation:   ri.Remediation,
			}
		}
	}
	for _, s := range ai.ShadowAPIs {
		dto.ShadowAPIs = append(dto.ShadowAPIs, ShadowAPIDTO{RouterName: s.RouterName, Reason: s.Reason})
	}
	for _, a := range ai.AggressivityAlerts {
		dto.AggressivityAlerts = append(dto.AggressivityAlerts, AggressivityDTO{
			ServiceName: a.ServiceName,
			Assessment:  a.Assessment,
			Reasoning:   a.Reasoning,
			SuspectedIP: a.SuspectedIP,
		})
	}
	return dto
}

func ToDriftAlertDTOs(alerts []domain.DriftAlert) []DriftAlertDTO {
	out := make([]DriftAlertDTO, 0, len(alerts))
	for _, a := range alerts {
		out = append(out, DriftAlertDTO{
			RouterName: a.RouterName,
			LostChecks: a.LostChecks,
			OldScore:   a.OldScore,
			NewScore:   a.NewScore,
		})
	}
	return out
}

func ToPolicyDTOs(policies []domain.Policy) []PolicyDTO {
	out := make([]PolicyDTO, 0, len(policies))
	for _, p := range policies {
		req := make([]string, len(p.Required))
		for i, r := range p.Required {
			req[i] = string(r)
		}
		out = append(out, PolicyDTO{
			Name:        p.Name,
			Pattern:     p.Pattern,
			Required:    req,
			Description: p.Description,
		})
	}
	return out
}

func ToAccessPageDTO(p app.AccessPage) AccessPageDTO {
	dto := AccessPageDTO{
		Items:     make([]AccessIPDTO, 0, len(p.Items)),
		Total:     p.Total,
		Page:      p.Page,
		PageSize:  p.PageSize,
		Countries: toAccessCountryDTOs(p.Countries),
	}
	for _, it := range p.Items {
		loc := it.Location
		dto.Items = append(dto.Items, AccessIPDTO{
			IP:            it.IP,
			CountryCode:   loc.CountryCode,
			CountryName:   loc.CountryName,
			City:          loc.City,
			Latitude:      loc.Latitude,
			Longitude:     loc.Longitude,
			ASN:           loc.ASN,
			ASNOrg:        loc.ASNOrg,
			Requests:      it.Requests,
			Count4xx:      it.Count4xx,
			Count5xx:      it.Count5xx,
			ErrorRate:     it.ErrorRate(),
			TopRouter:     it.TopRouter,
			Verdict:       string(it.Classification.Verdict),
			VerdictSource: string(it.Classification.Source),
			LastSeen:      it.LastSeen,
			Blocked:       it.Blocked,
			AIBots:        toAIBotClaimDTOs(it.AIBots),
		})
	}
	return dto
}

func toAccessCountryDTOs(countries []domain.CountryAccess) []AccessCountryDTO {
	out := make([]AccessCountryDTO, 0, len(countries))
	for _, c := range countries {
		out = append(out, AccessCountryDTO{
			CountryCode: c.CountryCode,
			CountryName: c.CountryName,
			IPs:         c.IPs,
			Requests:    c.Requests,
		})
	}
	return out
}

func ToAccessMapDTO(m domain.AccessMap) AccessMapDTO {
	dto := AccessMapDTO{
		Countries: toAccessCountryDTOs(m.Countries),
		Cities:    make([]AccessCityDTO, 0, len(m.Cities)),
	}
	for _, c := range m.Cities {
		dto.Cities = append(dto.Cities, AccessCityDTO{
			CountryCode: c.CountryCode,
			CountryName: c.CountryName,
			City:        c.City,
			Latitude:    c.Latitude,
			Longitude:   c.Longitude,
			IPs:         c.IPs,
			Requests:    c.Requests,
		})
	}
	return dto
}

func ToSpikeAlertsDTO(list []domain.SpikeAlertStatus) SpikeAlertsDTO {
	dto := SpikeAlertsDTO{Alerts: make([]SpikeAlertDTO, 0, len(list))}
	for _, a := range list {
		dto.Alerts = append(dto.Alerts, SpikeAlertDTO{
			Dimension: string(a.Dimension),
			Key:       a.Key,
			Label:     a.Label,
			Hour:      a.Hour,
			Requests:  a.Requests,
			Baseline:  a.Baseline,
			At:        a.At,
			Active:    a.Active,
		})
	}
	return dto
}

// dayJSONLayout is how days (not instants) are sent in JSON.
const dayJSONLayout = "2006-01-02"

// ToIPSheetDTO converts the IP sheet. encoding/json escapes <, > and & in the
// attacker-chosen paths and user agents; that must stay on.
func ToIPSheetDTO(s app.IPSheet) IPSheetDTO {
	loc := s.Location
	dto := IPSheetDTO{
		IP:            s.IP,
		From:          s.From.Format(dayJSONLayout),
		To:            s.To.Format(dayJSONLayout),
		CountryCode:   loc.CountryCode,
		CountryName:   loc.CountryName,
		City:          loc.City,
		ASN:           loc.ASN,
		ASNOrg:        loc.ASNOrg,
		Blocked:       s.Blocked,
		Trusted:       s.Trusted,
		Days:          make([]IPDayDTO, 0, len(s.Days)),
		TopPaths:      toKeyCountDTOs(s.TopPaths),
		TopUserAgents: toKeyCountDTOs(s.TopUserAgents),
		ShieldEvents:  make([]ShieldEventDTO, 0, len(s.ShieldEvents)),
	}
	for _, d := range s.Days {
		dto.Days = append(dto.Days, IPDayDTO{
			Day:           d.Day.Format(dayJSONLayout),
			Requests:      d.Requests,
			Count4xx:      d.Count4xx,
			Count5xx:      d.Count5xx,
			Verdict:       string(d.Classification.Verdict),
			VerdictSource: string(d.Classification.Source),
		})
	}
	for _, e := range s.ShieldEvents {
		dto.ShieldEvents = append(dto.ShieldEvents, ShieldEventDTO{
			Action:      string(e.Action),
			Origin:      string(e.Origin),
			DurationMin: e.DurationMin,
			At:          e.At,
		})
	}
	return dto
}

func toKeyCountDTOs(counts []domain.KeyCount) []KeyCountDTO {
	out := make([]KeyCountDTO, 0, len(counts))
	for _, c := range counts {
		out = append(out, KeyCountDTO{Value: c.Value, Requests: c.Requests})
	}
	return out
}
