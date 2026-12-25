package llm

import (
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/janus-project/janus/domain"
)

// VLLMAnalyst implements domain.AIAnalyst using a local vLLM server.
type VLLMAnalyst struct {
	client           *Client
	env              string
	knownMiddlewares []string
	protectedIPs     func() []string // optional: returns immune IPs at analysis time
	suspects         func() []domain.SuspectIP // optional: attackers seen in the access log
}

// NewAnalyst creates a VLLMAnalyst backed by the given Client.
// env is the deployment label (e.g. "production") and knownMiddlewares is the
// list of middleware names considered trusted/secure in this environment.
func NewAnalyst(client *Client, env string, knownMiddlewares []string) *VLLMAnalyst {
	if env == "" {
		env = "production"
	}
	return &VLLMAnalyst{
		client:           client,
		env:              env,
		knownMiddlewares: knownMiddlewares,
	}
}

// WithProtectedIPs attaches a function that returns the current immune IPs.
// These are included in the AI context so it never recommends blocking them.
func (a *VLLMAnalyst) WithProtectedIPs(fn func() []string) *VLLMAnalyst {
	a.protectedIPs = fn
	return a
}

// WithSuspects attaches a function that returns the IPs the access log shows misbehaving.
// They are the only addresses the model may name as suspected_ip.
func (a *VLLMAnalyst) WithSuspects(fn func() []domain.SuspectIP) *VLLMAnalyst {
	a.suspects = fn
	return a
}

// Analyze sends the full audit context to the vLLM model, parses the structured
// JSON response, and returns an enriched AuditReport.
// If the model is unreachable or returns unparseable output the original report
// is returned with a Fallback AIInsights so the UI can show "AI Unavailable".
func (a *VLLMAnalyst) Analyze(report domain.AuditReport, snapshot domain.NetworkSnapshot) (domain.AuditReport, error) {
	start := time.Now()

	var protected []string
	if a.protectedIPs != nil {
		protected = a.protectedIPs()
	}
	var suspects []domain.SuspectIP
	if a.suspects != nil {
		suspects = a.suspects()
	}
	userContent := BuildContext(report, snapshot, a.env, a.knownMiddlewares, protected, suspects)
	reply, usage, err := a.client.Chat(SystemPrompt, userContent)
	if err != nil {
		report.AIInsights = fallbackInsights(err)
		return report, fmt.Errorf("vLLM chat: %w", err)
	}

	dto, err := ParseResponse(reply)
	if err != nil {
		report.AIInsights = fallbackInsights(err)
		return report, fmt.Errorf("parse AI response: %w", err)
	}

	insights := &domain.AIInsights{
		Thought:          dto.Thought,
		Summary:          dto.Summary,
		Severity:         dto.Severity,
		Correlations:     dto.Correlations,
		RouterInsights:   make(map[string]domain.RouterInsight, len(dto.RouterInsights)),
		PromptTokens:     usage.PromptTokens,
		CompletionTokens: usage.CompletionTokens,
		TokensUsed:       usage.TotalTokens,
		LatencyMs:        time.Since(start).Milliseconds(),
		GeneratedAt:      time.Now().UTC(),
	}

	routers := make(map[string]domain.Router, len(report.RouterAudits))
	for _, ra := range report.RouterAudits {
		routers[ra.Router.Name] = ra.Router
	}
	for name, ri := range dto.RouterInsights {
		insights.RouterInsights[name] = domain.RouterInsight{
			Analysis:      ri.Analysis,
			AttackSurface: ri.AttackSurface,
			Severity:      ri.Severity,
			Remediation:   keepMiddlewares(routers[name], ri.Remediation),
		}
	}
	for _, s := range dto.ShadowAPIs {
		insights.ShadowAPIs = append(insights.ShadowAPIs, domain.ShadowAPIAlert{
			RouterName: s.RouterName,
			Reason:     s.Reason,
		})
	}
	for _, ag := range dto.AggressivityAnalysis {
		insights.AggressivityAlerts = append(insights.AggressivityAlerts, domain.AggressivityAlert{
			ServiceName: ag.ServiceName,
			Assessment:  ag.Assessment,
			Reasoning:   ag.Reasoning,
			SuspectedIP: confirmedSuspect(ag.SuspectedIP, suspects),
		})
	}

	// Overlay per-router AI reasoning onto RouterAudit entries.
	enriched := make([]domain.RouterAudit, len(report.RouterAudits))
	for i, ra := range report.RouterAudits {
		if ri, ok := insights.RouterInsights[ra.Router.Name]; ok {
			ra.AIReasoning = ri.Analysis
		}
		enriched[i] = ra
	}

	report.RouterAudits = enriched
	report.AIInsights = insights
	return report, nil
}

// middlewaresLabel splits a "traefik.http.routers.<name>.middlewares=<list>" label.
var middlewaresLabel = regexp.MustCompile(`(?i)^(.*traefik\.http\.routers\.[^.=\s]+\.middlewares["']?\s*[=:]\s*)(.*)$`)

// keepMiddlewares rewrites the suggested router labels so that they keep the middlewares
// router already has: the model may suggest only the new ones, which would drop the rest.
func keepMiddlewares(router domain.Router, remediation []string) []string {
	out := make([]string, len(remediation))
	for i, line := range remediation {
		out[i] = line
		if m := middlewaresLabel.FindStringSubmatch(strings.Trim(line, "\"' ")); m != nil {
			added := strings.Split(strings.Trim(m[2], "\"' "), ",")
			out[i] = m[1] + strings.Join(router.MiddlewaresWith(added), ",")
		}
	}
	return out
}

// confirmedSuspect returns ip only when it is one of the suspects given to the model.
// Anything else was made up and must never reach the Shield or the dashboard.
func confirmedSuspect(ip string, suspects []domain.SuspectIP) string {
	ip = strings.TrimSpace(ip)
	for _, s := range suspects {
		if s.IP == ip {
			return ip
		}
	}
	if ip != "" {
		slog.Warn("AI audit: discarded suspected IP not backed by the access log", "ip", ip)
	}
	return ""
}

func fallbackInsights(cause error) *domain.AIInsights {
	return &domain.AIInsights{
		Summary:     "AI analysis currently unavailable.",
		Correlations: []string{cause.Error()},
		GeneratedAt: time.Now().UTC(),
		Fallback:    true,
	}
}
