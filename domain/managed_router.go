package domain

import "strings"

// Janus writes its own routers for Traefik: one that refuses the blocked IPs, copies of the
// routers of the sites that have rules, those of the traps and those that refuse AI bots. They are not sites and must not be shown as such.
const (
	BlockRouterName   = "janus-block"
	siteCopyPrefix    = "janus-site-"
	trapPrefix        = "janus-trap-"
	botsPrefix        = "janus-bots-"
	janusFileProvider = "@file"
)

// IsBlockRouter reports whether name is the router that refuses the blocked IPs. Traefik puts
// the entrypoint before the name when it splits a router that has several.
func IsBlockRouter(name string) bool {
	return strings.HasSuffix("-"+name, "-"+BlockRouterName+janusFileProvider)
}

// SiteCopyName returns the name, without provider, of the copy of a router. The provider of
// the original goes last, after a dot, so that OriginalRouter can undo it.
func SiteCopyName(router string) string { return siteCopyPrefix + unqualified(router) }

// TrapRouterName returns the name, without provider, of the router that sends the trap path
// of a router to Janus.
func TrapRouterName(router string) string { return trapPrefix + unqualified(router) }

// IsTrapRouter reports whether name is one of those routers.
func IsTrapRouter(name string) bool {
	return strings.HasPrefix(name, trapPrefix) && strings.HasSuffix(name, janusFileProvider)
}

// AIBotRouterName returns the name, without provider, of the router that refuses the AI bots
// of a router.
func AIBotRouterName(router string) string { return botsPrefix + unqualified(router) }

// AIBotRouterOf returns the router whose AI bots name refuses.
func AIBotRouterOf(name string) (original string, ok bool) { return originalOf(name, botsPrefix) }

func unqualified(router string) string {
	base, provider, _ := strings.Cut(router, "@")
	return base + "." + provider
}

// OriginalRouter returns the router that name is a copy of.
func OriginalRouter(name string) (original string, isCopy bool) {
	return originalOf(name, siteCopyPrefix)
}

func originalOf(name, prefix string) (original string, ok bool) {
	copied, ok := strings.CutSuffix(name, janusFileProvider)
	if !ok {
		return name, false
	}
	if copied, ok = strings.CutPrefix(copied, prefix); !ok {
		return name, false
	}
	dot := strings.LastIndex(copied, ".")
	if dot < 0 {
		return name, false
	}
	return copied[:dot] + "@" + copied[dot+1:], true
}
