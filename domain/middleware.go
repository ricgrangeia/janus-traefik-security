package domain

import "slices"

// MiddlewareType is a value object identifying the security category of a middleware.
// The infrastructure mapper is responsible for translating Traefik's raw type
// strings (e.g. "basicauth") into these domain-level constants.
type MiddlewareType string

const (
	MiddlewareAuth        MiddlewareType = "auth"         // basicauth, digestauth, forwardauth
	MiddlewareRateLimit   MiddlewareType = "rate_limit"   // ratelimit
	MiddlewareIPAllowlist MiddlewareType = "ip_allowlist" // ipallowlist, ipwhitelist
	MiddlewareWAF         MiddlewareType = "waf"          // future: plugin-based WAF
	MiddlewareUnknown     MiddlewareType = ""
)

// GateMiddlewareName is the forwardAuth middleware Janus writes for Traefik to enforce
// the IP blocklist.
const GateMiddlewareName = "janus-gate"

// MiddlewareDescriptor is a value object describing a resolved middleware instance.
// Equality is determined by field values, not by object identity.
type MiddlewareDescriptor struct {
	Name     string
	Type     MiddlewareType
	Members  []MiddlewareType // for a chain: the types of the middlewares inside it
	Provider string
}

// Provides reports whether the middleware, or any member of a chain, is of type t.
func (m MiddlewareDescriptor) Provides(t MiddlewareType) bool {
	return m.Type == t || slices.Contains(m.Members, t)
}
