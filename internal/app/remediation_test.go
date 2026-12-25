package app

import (
	"strings"
	"testing"

	"github.com/janus-project/janus/domain"
)

func TestDockerLabelsKeepExistingMiddlewares(t *testing.T) {
	issues := []domain.SecurityIssue{domain.IssueNoAuth, domain.IssueNoRateLimit}
	for name, c := range map[string]struct {
		existing []string
		want     string
	}{
		"none":     {nil, "middlewares=app-auth@docker,app-ratelimit@docker\""},
		"existing": {[]string{"janus-gate@file", "headers@docker"}, "middlewares=janus-gate@file,headers@docker,app-auth@docker,app-ratelimit@docker\""},
		"repeated": {[]string{"app-auth@docker"}, "middlewares=app-auth@docker,app-ratelimit@docker\""},
	} {
		t.Run(name, func(t *testing.T) {
			got := FormatDockerLabels(domain.Router{Name: "app@docker", Middlewares: c.existing}, issues)
			if !strings.Contains(got, "traefik.http.routers.app."+c.want) {
				t.Errorf("labels:\n%s\nwant %s", got, c.want)
			}
		})
	}
}
