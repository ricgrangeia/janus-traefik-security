// Package api exposes Janus's HTTP/JSON surface. All JSON tags live here — the
// domain layer is kept pure. Handlers convert domain values into DTOs before
// encoding. This is the Anti-Corruption Layer between HTTP and the domain.
package api

import (
	"time"

	"github.com/janus-project/janus/domain"
)

type StatusResponse struct {
	Timestamp      time.Time        `json:"timestamp"`
	TraefikOK      bool             `json:"traefik_ok"`
	OverallScore   int              `json:"overall_score"`
	RedFlags       []RouterAuditDTO `json:"red_flags"`
	PulseAlerts    []PulseAlertDTO  `json:"pulse_alerts"`
	MetricsEnabled bool             `json:"metrics_enabled"`
	SiteOptions    bool             `json:"site_options"` // the options of each site can be changed
	BlockRouter    bool             `json:"block_router"` // Traefik refuses the blocked IPs on its own
	Overview       *OverviewDTO     `json:"overview,omitempty"`
	AIInsights     *AIInsightsDTO   `json:"ai_insights,omitempty"`
	AIEnabled      bool             `json:"ai_enabled"`
	Policies       []PolicyDTO      `json:"policies,omitempty"`
	DriftAlerts    []DriftAlertDTO  `json:"drift_alerts,omitempty"`
	Error          string           `json:"error,omitempty"`
}

type OverviewDTO struct {
	HTTP      HTTPStatsDTO `json:"http"`
	Providers []string     `json:"providers"`
}

type HTTPStatsDTO struct {
	Routers     EntityStatsDTO `json:"routers"`
	Services    EntityStatsDTO `json:"services"`
	Middlewares EntityStatsDTO `json:"middlewares"`
}

type EntityStatsDTO struct {
	Total    int `json:"total"`
	Warnings int `json:"warnings"`
	Errors   int `json:"errors"`
}

type RouterAuditDTO struct {
	RouterName         string               `json:"router_name"`
	Rule               string               `json:"rule"`
	Provider           string               `json:"provider"`
	Issues             []IssueDTO           `json:"issues"`
	PolicyViolations   []PolicyViolationDTO `json:"policy_violations,omitempty"`
	Score              int                  `json:"score"`
	IsRedirect         bool                 `json:"is_redirect"`
	Login              string               `json:"login,omitempty"`
	AIReasoning        string               `json:"ai_reasoning,omitempty"`
	RemediationSnippet string               `json:"remediation_snippet,omitempty"`
}

type PolicyDTO struct {
	Name        string   `json:"name"`
	Pattern     string   `json:"pattern"`
	Required    []string `json:"required"`
	Description string   `json:"description"`
}

type PolicyViolationDTO struct {
	PolicyName string   `json:"policy_name"`
	Pattern    string   `json:"pattern"`
	Missing    []string `json:"missing"`
}

type DriftAlertDTO struct {
	RouterName string   `json:"router_name"`
	LostChecks []string `json:"lost_checks"`
	OldScore   int      `json:"old_score"`
	NewScore   int      `json:"new_score"`
}

type IssueDTO struct {
	Code        string `json:"code"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	AIReasoning string `json:"ai_reasoning,omitempty"`
}

type PulseAlertDTO struct {
	ServiceName string  `json:"service_name"`
	Total       float64 `json:"total_requests"`
	Count4xx    float64 `json:"count_4xx"`
	Count5xx    float64 `json:"count_5xx"`
	ErrorRate   float64 `json:"error_rate"`
}

type AIInsightsDTO struct {
	Thought            string                      `json:"thought,omitempty"`
	Summary            string                      `json:"summary"`
	Severity           int                         `json:"severity"`
	Correlations       []string                    `json:"correlations"`
	ShadowAPIs         []ShadowAPIDTO              `json:"shadow_apis"`
	AggressivityAlerts []AggressivityDTO           `json:"aggressivity_alerts"`
	RouterInsights     map[string]RouterInsightDTO `json:"router_insights,omitempty"`
	PromptTokens       int                         `json:"prompt_tokens"`
	CompletionTokens   int                         `json:"completion_tokens"`
	TokensUsed         int                         `json:"tokens_used"`
	LatencyMs          int64                       `json:"latency_ms"`
	GeneratedAt        time.Time                   `json:"generated_at"`
	Fallback           bool                        `json:"fallback"`
}

type ShadowAPIDTO struct {
	RouterName string `json:"router_name"`
	Reason     string `json:"reason"`
}

type AggressivityDTO struct {
	ServiceName string `json:"service_name"`
	Assessment  string `json:"assessment"`
	Reasoning   string `json:"reasoning"`
	SuspectedIP string `json:"suspected_ip,omitempty"`
}

type RouterInsightDTO struct {
	Analysis      string   `json:"analysis"`
	AttackSurface string   `json:"attack_surface"`
	Severity      int      `json:"severity"`
	Remediation   []string `json:"remediation"`
}

// SiteOptionsDTO is the body of PUT /api/v1/site.
type SiteOptionsDTO struct {
	Router     string   `json:"router"`
	Login      string   `json:"login"`
	RateLimit  string   `json:"rate_limit"`
	AllowedIPs []string `json:"allowed_ips"`
	TrapPath   string   `json:"trap_path"` // empty = no trap

	BlockAIBots []domain.AIBotKind `json:"block_ai_bots"` // training, search or user
}

// SiteDTO is the response of /api/v1/site.
type SiteDTO struct {
	SiteOptionsDTO
	Site     []string `json:"site"`    // domains, or the router name when its rule has none
	Routers  []string `json:"routers"` // every router the options apply to
	HasRules bool     `json:"has_rules"`
	Active   bool     `json:"active"` // Traefik is enforcing the rules
	Warning  string   `json:"warning,omitempty"`

	TrapActive bool `json:"trap_active"` // Traefik is serving the trap
	BotsActive bool `json:"bots_active"` // Traefik is refusing those AI bots

	HasDomain bool     `json:"has_domain"`     // false: other routers may serve the same address
	Rule      string   `json:"rule,omitempty"` // rule of the only router, when HasDomain is false
	Uncovered []string `json:"uncovered"`      // routers that may serve its domains without the rules
}

// AccessPageDTO is the response of GET /api/v1/access.
type AccessPageDTO struct {
	Items     []AccessIPDTO      `json:"items"`
	Total     int                `json:"total"`
	Page      int                `json:"page"`
	PageSize  int                `json:"page_size"`
	Countries []AccessCountryDTO `json:"countries"`
}

type AccessIPDTO struct {
	IP            string    `json:"ip"`
	CountryCode   string    `json:"country_code"`
	CountryName   string    `json:"country_name"`
	City          string    `json:"city"`
	Latitude      float64   `json:"latitude"`
	Longitude     float64   `json:"longitude"`
	ASN           uint      `json:"asn"`
	ASNOrg        string    `json:"asn_org"`
	Requests      int       `json:"requests"`
	Count4xx      int       `json:"count_4xx"`
	Count5xx      int       `json:"count_5xx"`
	ErrorRate     float64   `json:"error_rate"`
	TopRouter     string    `json:"top_router"`
	Verdict       string    `json:"verdict"`
	VerdictSource string    `json:"verdict_source"`
	LastSeen      time.Time `json:"last_seen"`
	Blocked       bool      `json:"blocked"`

	AIBots []AIBotClaimDTO `json:"ai_bots"` // bots it claims to be
}

type AccessCountryDTO struct {
	CountryCode string `json:"country_code"`
	CountryName string `json:"country_name"`
	IPs         int    `json:"ips"`
	Requests    int    `json:"requests"`
}

// AccessMapDTO is the response of GET /api/v1/access/map.
type AccessMapDTO struct {
	Countries []AccessCountryDTO `json:"countries"`
	Cities    []AccessCityDTO    `json:"cities"`
}

type AccessCityDTO struct {
	CountryCode string  `json:"country_code"`
	CountryName string  `json:"country_name"`
	City        string  `json:"city"`
	Latitude    float64 `json:"latitude"`
	Longitude   float64 `json:"longitude"`
	IPs         int     `json:"ips"`
	Requests    int     `json:"requests"`
}

// SpikeAlertsDTO is the response of GET /api/v1/access/alerts.
type SpikeAlertsDTO struct {
	Alerts []SpikeAlertDTO `json:"alerts"`
}

type SpikeAlertDTO struct {
	Dimension string    `json:"dimension"`
	Key       string    `json:"key"`
	Label     string    `json:"label"`
	Hour      time.Time `json:"hour"`
	Requests  int       `json:"requests"`
	Baseline  float64   `json:"baseline"`
	At        time.Time `json:"at"`
	Active    bool      `json:"active"`
}

// IPSheetDTO is the response of GET /api/v1/access/ip/{ip}.
type IPSheetDTO struct {
	IP            string           `json:"ip"`
	From          string           `json:"from"` // YYYY-MM-DD
	To            string           `json:"to"`
	CountryCode   string           `json:"country_code"`
	CountryName   string           `json:"country_name"`
	City          string           `json:"city"`
	ASN           uint             `json:"asn"`
	ASNOrg        string           `json:"asn_org"`
	Blocked       bool             `json:"blocked"`
	Trusted       bool             `json:"trusted"`
	Days          []IPDayDTO       `json:"days"`
	TopPaths      []KeyCountDTO    `json:"top_paths"`
	TopUserAgents []KeyCountDTO    `json:"top_user_agents"`
	ShieldEvents  []ShieldEventDTO `json:"shield_events"`
}

type IPDayDTO struct {
	Day           string `json:"day"` // YYYY-MM-DD
	Requests      int    `json:"requests"`
	Count4xx      int    `json:"count_4xx"`
	Count5xx      int    `json:"count_5xx"`
	Verdict       string `json:"verdict"`
	VerdictSource string `json:"verdict_source"`
}

type KeyCountDTO struct {
	Value    string `json:"value"`
	Requests int    `json:"requests"`
}

type ShieldEventDTO struct {
	Action      string    `json:"action"`
	Origin      string    `json:"origin"`
	DurationMin int       `json:"duration_min"`
	At          time.Time `json:"at"`
}

// Assert compile-time use of domain — we intentionally import domain so this
// package is co-located with its source of truth (the domain types it mirrors).
var _ = domain.SeverityLow
