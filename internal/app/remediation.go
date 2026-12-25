package app

import (
	"fmt"
	"strings"

	"github.com/janus-project/janus/domain"
)

// FormatDockerLabels returns a copy-pasteable Docker Compose labels block.
// The labels fix the heuristic issues and keep the middlewares the router already has.
func FormatDockerLabels(router domain.Router, issues []domain.SecurityIssue) string {
	lines := standardLabels(router, issues)
	if len(lines) == 0 {
		return ""
	}

	var sb strings.Builder
	sb.WriteString("labels:\n")
	for _, l := range lines {
		fmt.Fprintf(&sb, "  - \"%s\"\n", l)
	}
	return sb.String()
}

// standardLabels generates Traefik label suggestions from heuristic SecurityIssues.
func standardLabels(router domain.Router, issues []domain.SecurityIssue) []string {
	base, _, _ := strings.Cut(router.Name, "@")

	var mwNames []string
	var extraLabels []string

	for _, issue := range issues {
		switch issue.Code {
		case "SEC-001": // missing auth
			name := base + "-auth"
			mwNames = append(mwNames, name+"@docker")
			extraLabels = append(extraLabels,
				fmt.Sprintf("traefik.http.middlewares.%s.basicauth.users=admin:$$apr1$$replace-me$$hash", name),
			)
		case "SEC-003": // missing rate limit
			name := base + "-ratelimit"
			mwNames = append(mwNames, name+"@docker")
			extraLabels = append(extraLabels,
				fmt.Sprintf("traefik.http.middlewares.%s.ratelimit.average=100", name),
				fmt.Sprintf("traefik.http.middlewares.%s.ratelimit.burst=50", name),
			)
		case "SEC-004": // missing IP allowlist
			name := base + "-allowlist"
			mwNames = append(mwNames, name+"@docker")
			extraLabels = append(extraLabels,
				fmt.Sprintf("traefik.http.middlewares.%s.ipallowlist.sourcerange=10.0.0.0/8,192.168.0.0/16", name),
			)
		}
	}

	if len(mwNames) == 0 {
		return nil
	}

	header := fmt.Sprintf("traefik.http.routers.%s.middlewares=%s", base, strings.Join(router.MiddlewaresWith(mwNames), ","))
	return append([]string{header}, extraLabels...)
}
