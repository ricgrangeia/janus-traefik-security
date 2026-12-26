package app

import (
	"fmt"
	"strings"

	"github.com/janus-project/janus/domain"
)

// FormatDockerLabels returns a copy-pasteable Docker Compose labels block.
// The labels fix the heuristic issues and keep the middlewares the router already has.
func FormatDockerLabels(router domain.Router, issues []domain.SecurityIssue) string {
	lines, example := standardLabels(router, issues)
	if len(lines) == 0 {
		return ""
	}

	var sb strings.Builder
	sb.WriteString(example)
	sb.WriteString("labels:\n")
	for _, l := range lines {
		fmt.Fprintf(&sb, "  - \"%s\"\n", l)
	}
	return sb.String()
}

// standardLabels generates Traefik label suggestions from heuristic SecurityIssues. example is
// a comment for the labels that cannot be used as they are.
func standardLabels(router domain.Router, issues []domain.SecurityIssue) (labels []string, example string) {
	base, _, _ := strings.Cut(router.Name, "@")

	var mwNames []string
	var extraLabels []string

	for _, issue := range issues {
		switch issue.Code {
		case domain.IssueNoAuth.Code:
			example = "# Example only: replace the user and hash with yours (htpasswd -nB user, with each $ doubled).\n" +
				"# If the application has its own login do not add this; set it in the site options instead.\n"
			name := base + "-auth"
			mwNames = append(mwNames, name+"@docker")
			extraLabels = append(extraLabels,
				fmt.Sprintf("traefik.http.middlewares.%s.basicauth.users=REPLACE-USER:REPLACE-HASH", name),
			)
		case domain.IssueNoRateLimit.Code:
			name := base + "-ratelimit"
			mwNames = append(mwNames, name+"@docker")
			extraLabels = append(extraLabels,
				fmt.Sprintf("traefik.http.middlewares.%s.ratelimit.average=100", name),
				fmt.Sprintf("traefik.http.middlewares.%s.ratelimit.burst=300", name),
			)
			// A missing IP allowlist gets no label: a made-up range would shut everyone out.
		}
	}

	if len(mwNames) == 0 {
		return nil, ""
	}

	header := fmt.Sprintf("traefik.http.routers.%s.middlewares=%s", base, strings.Join(router.MiddlewaresWith(mwNames), ","))
	return append([]string{header}, extraLabels...), example
}
