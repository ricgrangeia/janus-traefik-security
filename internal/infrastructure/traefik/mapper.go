package traefik

import (
	"slices"
	"strings"

	"github.com/janus-project/janus/domain"
)

// secureEntrypoints are Traefik entrypoint names that imply TLS is expected.
// This knowledge lives in the ACL — not in the domain — because "websecure"
// is a Traefik convention, not a universal concept.
var secureEntrypoints = map[string]bool{
	"websecure": true,
	"https":     true,
	"443":       true,
}

// ToSnapshot is the Anti-Corruption Layer entry point.
// It translates Traefik's API DTOs into a domain.NetworkSnapshot,
// resolving all Traefik-specific naming conventions (raw middleware types,
// entrypoint names, provider suffixes) so the domain stays infrastructure-agnostic.
func ToSnapshot(raw *RawDataDTO, pulseAlerts []domain.PulseAlert, traefikOK bool) domain.NetworkSnapshot {
	return domain.NetworkSnapshot{
		TraefikOK:   traefikOK,
		Routers:     mapRouters(raw),
		Middlewares: mapMiddlewares(raw.Middlewares),
		PulseAlerts: pulseAlerts,
	}
}

// ── Private mapping functions ─────────────────────────────────────────────

func mapRouters(raw *RawDataDTO) []domain.Router {
	managed := managedMiddlewares(raw)
	routers := make([]domain.Router, 0, len(raw.Routers))
	for name, r := range raw.Routers {
		// Traefik's own internal routers are infrastructure noise — skip them.
		if strings.HasSuffix(name, "@internal") {
			continue
		}
		_, isCopy := domain.OriginalRouter(name)
		_, isBotBlock := domain.AIBotRouterOf(name)
		if isCopy || isBotBlock || domain.IsBlockRouter(name) || domain.IsTrapRouter(name) {
			continue
		}
		routers = append(routers, domain.Router{
			Name:        name,
			Rule:        r.Rule,
			Provider:    r.Provider,
			Entrypoints: r.EntryPoints,
			Middlewares: r.Middlewares,
			HasTLS:      r.TLS != nil,
			IsHTTPS:     hasSecureEntrypoint(r.EntryPoints),
			IsRedirect:  isRedirectOnlyRouter(r, raw.Middlewares),
			Status:      r.Status,
			Priority:    r.Priority,

			ManagedMiddlewares: managed[name],
		})
	}
	return routers
}

func mapMiddlewares(raw map[string]MiddlewareDTO) map[string]domain.MiddlewareDescriptor {
	out := make(map[string]domain.MiddlewareDescriptor, len(raw))
	for name, m := range raw {
		out[name] = domain.MiddlewareDescriptor{
			Name:     name,
			Type:     middlewareTypeOf(name, m),
			Members:  chainMembers(name, raw),
			Provider: m.Provider,
		}
	}
	return out
}

// chainMembers returns the known types inside a chain, or nil for any other middleware.
func chainMembers(name string, all map[string]MiddlewareDTO) []domain.MiddlewareType {
	if all[name].Chain == nil {
		return nil
	}
	var types []domain.MiddlewareType
	leaves, _ := expandChains([]string{name}, all)
	for leaf, m := range leaves {
		if t := middlewareTypeOf(leaf, m); t != domain.MiddlewareUnknown && !slices.Contains(types, t) {
			types = append(types, t)
		}
	}
	slices.Sort(types) // map order is random and the AI context hash must be stable
	return types
}

// expandChains resolves refs to middlewares, replacing each chain by its members at any
// depth. complete is false when some reference does not exist.
func expandChains(refs []string, all map[string]MiddlewareDTO) (leaves map[string]MiddlewareDTO, complete bool) {
	leaves, complete = map[string]MiddlewareDTO{}, true
	seen := map[string]bool{} // guards against chains that include themselves
	pending := slices.Clone(refs)
	for len(pending) > 0 {
		ref := pending[0]
		pending = pending[1:]
		if seen[ref] {
			continue
		}
		seen[ref] = true
		m, ok := resolveDTO(ref, all)
		switch {
		case !ok:
			complete = false
		case m.Chain != nil:
			pending = append(pending, m.Chain.Middlewares...)
		default:
			leaves[ref] = m
		}
	}
	return leaves, complete
}

// middlewareTypeOf maps a middleware to its security category. The Janus gate is a
// forwardAuth but only checks the IP blocklist, so it must not count as authentication.
func middlewareTypeOf(name string, m MiddlewareDTO) domain.MiddlewareType {
	if isGate(name) {
		return domain.MiddlewareUnknown
	}
	return mapMiddlewareType(m.Type)
}

func isGate(name string) bool {
	return strings.SplitN(name, "@", 2)[0] == domain.GateMiddlewareName
}

// mapMiddlewareType resolves Traefik's raw type string to a domain MiddlewareType.
// This is the single place where Traefik type names are known to the codebase.
func mapMiddlewareType(rawType string) domain.MiddlewareType {
	switch strings.ToLower(rawType) {
	case "basicauth", "digestauth", "forwardauth":
		return domain.MiddlewareAuth
	case "ratelimit":
		return domain.MiddlewareRateLimit
	case "ipallowlist", "ipwhitelist":
		return domain.MiddlewareIPAllowlist
	default:
		return domain.MiddlewareUnknown
	}
}

// isRedirectOnlyRouter returns true when every middleware on the router is a
// redirectscheme (the Janus gate aside) — meaning its sole purpose is HTTP→HTTPS redirection.
func isRedirectOnlyRouter(r RouterDTO, middlewares map[string]MiddlewareDTO) bool {
	if len(r.Middlewares) == 0 {
		return false
	}
	leaves, complete := expandChains(r.Middlewares, middlewares)
	if !complete || len(leaves) == 0 {
		return false
	}
	redirects := 0
	for ref, mw := range leaves {
		if isGate(ref) {
			continue // the gate may apply to a whole entrypoint, redirects included
		}
		if strings.ToLower(mw.Type) != "redirectscheme" {
			return false
		}
		redirects++
	}
	return redirects > 0
}

func hasSecureEntrypoint(eps []string) bool {
	for _, ep := range eps {
		if secureEntrypoints[strings.ToLower(ep)] {
			return true
		}
	}
	return false
}

// resolveDTO looks up a MiddlewareDTO by reference name, handling the optional
// @provider suffix that Traefik may or may not include in router middleware lists.
func resolveDTO(ref string, all map[string]MiddlewareDTO) (MiddlewareDTO, bool) {
	if mw, ok := all[ref]; ok {
		return mw, true
	}
	base := strings.SplitN(ref, "@", 2)[0]
	for key, mw := range all {
		if strings.SplitN(key, "@", 2)[0] == base {
			return mw, true
		}
	}
	return MiddlewareDTO{}, false
}
