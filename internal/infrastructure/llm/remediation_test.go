package llm

import (
	"slices"
	"testing"

	"github.com/janus-project/janus/domain"
)

func TestKeepMiddlewares(t *testing.T) {
	router := domain.Router{Name: "app@docker", Middlewares: []string{"janus-gate@file", "auth@docker"}}
	got := keepMiddlewares(router, []string{
		"traefik.http.routers.app.middlewares=auth,limit@docker",
		`"traefik.http.routers.app.middlewares=limit@docker"`,
		"traefik.http.middlewares.limit.ratelimit.average=100",
		"Add authentication to this router",
	})
	want := []string{
		"traefik.http.routers.app.middlewares=janus-gate@file,auth@docker,limit@docker",
		"traefik.http.routers.app.middlewares=janus-gate@file,auth@docker,limit@docker",
		"traefik.http.middlewares.limit.ratelimit.average=100",
		"Add authentication to this router",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}
