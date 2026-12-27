package domain

import (
	"slices"
	"testing"
)

func TestUncoveredRouters(t *testing.T) {
	site := func(rule string, priority int64) Router {
		return Router{Name: "app@docker", Rule: rule, Entrypoints: []string{"websecure"}, HasTLS: true, Priority: priority}
	}
	other := func(rule string, priority int64) Router {
		return Router{Name: "other@docker", Rule: rule, Entrypoints: []string{"websecure"}, HasTLS: true, Priority: priority}
	}
	plain := site("Host(`app.example.com`)", 23)
	redirect, http := other("PathPrefix(`/`)", 99), other("PathPrefix(`/`)", 1)
	redirect.IsRedirect = true
	http.Entrypoints, http.HasTLS = []string{"web"}, false

	for name, c := range map[string]struct {
		own, other Router
		want       bool
	}{
		"regexp that matches":           {plain, other("HostRegexp(`^.+\\.example\\.com$`)", 50), true},
		"regexp with a group":           {plain, other("HostRegexp(`^(app|www)\\.example\\.com$`) && PathPrefix(`/x`)", 50), true},
		"regexp in double quotes":       {plain, other(`HostRegexp("^.+\\.example\\.com$")`, 50), true},
		"regexp of another domain":      {plain, other("HostRegexp(`^.+\\.example\\.org$`)", 50), false},
		"regexp in the old syntax":      {plain, other("HostRegexp(`{sub:[a-z]+}.example.com`)", 50), true},
		"regexp besides another domain": {plain, other("Host(`x.org`) || HostRegexp(`^.+\\.example\\.com$`)", 50), true},
		"no domain":                     {plain, other("PathPrefix(`/api`)", 50), true},
		"excluded domain":               {plain, other("!Host(`x.org`)", 50), true},
		"another domain":                {plain, other("Host(`x.org`)", 50), false},
		"lower priority":                {plain, other("PathPrefix(`/`)", 1), false},
		"lower priority, partial site":  {site("Host(`app.example.com`) && PathPrefix(`/a`)", 40), other("PathPrefix(`/`)", 1), true},
		"lower priority, other entry":   {plain, http, true},
		"only redirects":                {plain, redirect, false},
	} {
		s := Site{Keys: SiteKeys(c.own.Name, c.own.Rule), Routers: []Router{c.own}}
		if got := slices.Equal(s.Uncovered([]Router{c.own, c.other}), []string{"other@docker"}); got != c.want {
			t.Errorf("%s: uncovered = %v, want %v", name, got, c.want)
		}
	}
}
