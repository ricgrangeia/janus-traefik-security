package domain

import "strings"

// Router is an entity representing a Traefik router and its observed state.
// It is identified by its Name — two routers with the same name are the same entity.
type Router struct {
	Name        string
	Rule        string
	Provider    string
	Entrypoints []string
	Middlewares []string // middleware reference names, resolved via NetworkSnapshot
	HasTLS      bool
	IsHTTPS     bool // set by the infrastructure mapper based on entrypoint type
	IsRedirect  bool // true when the router's sole purpose is HTTP→HTTPS redirection
	Status      string
	Priority    int64

	Login              LoginKind // chosen by the administrator
	ManagedMiddlewares []string  // enforced by Janus on a copy of this router, not set on it
}

// ID returns the unique identifier of this router entity.
func (r Router) ID() string {
	return r.Name
}

// RequiresTLSAudit returns true when TLS compliance should be enforced.
// Only routers bound to a secure (HTTPS) entrypoint are expected to have TLS.
func (r Router) RequiresTLSAudit() bool {
	return r.IsHTTPS
}

// MiddlewaresWith returns the router's middlewares followed by the added ones it does not
// have yet. Traefik replaces the whole list, so any suggested list must keep the current
// entries. A name without "@provider" matches the same name from any provider.
func (r Router) MiddlewaresWith(added []string) []string {
	out := append([]string(nil), r.Middlewares...)
	for _, name := range added {
		if name = strings.TrimSpace(name); name != "" && !containsMiddleware(out, name) {
			out = append(out, name)
		}
	}
	return out
}

func containsMiddleware(list []string, name string) bool {
	base, _, qualified := strings.Cut(name, "@")
	for _, m := range list {
		mBase, _, mQualified := strings.Cut(m, "@")
		if m == name || (mBase == base && !(qualified && mQualified)) {
			return true
		}
	}
	return false
}
