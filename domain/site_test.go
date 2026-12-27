package domain

import (
	"slices"
	"testing"
)

func TestSiteKeys(t *testing.T) {
	for rule, want := range map[string][]string{
		"Host(`Cloud.test`)": {"cloud.test"},
		"(Host(`b.test`) || Host(`a.test`)) && PathPrefix(`/x`)": {"a.test", "b.test"},
		"Host(`a.test`, `b.test`)":                               {"a.test", "b.test"},
		"Host(`a.test`) && !Host(`b.test`)":                      {"a.test"},
		"HostRegexp(`.+`)":                                       {"r@docker"},
		"PathPrefix(`/api`)":                                     {"r@docker"},
	} {
		if got := SiteKeys("r@docker", rule); !slices.Equal(got, want) {
			t.Errorf("SiteKeys(%s) = %v, want %v", rule, got, want)
		}
	}
}

func TestGroupSitesJoinsSharedDomains(t *testing.T) {
	sites := GroupSites([]Router{
		{Name: "a", Rule: "Host(`a.test`)"},
		{Name: "b", Rule: "Host(`b.test`)"},
		{Name: "other", Rule: "Host(`other.test`)"},
		{Name: "ab", Rule: "Host(`a.test`) || Host(`b.test`)"},
	})
	if len(sites) != 2 {
		t.Fatalf("%d sites, want 2: %+v", len(sites), sites)
	}
	for _, s := range sites {
		if want := len(s.Routers) == 3; want != slices.Equal(s.Keys, []string{"a.test", "b.test"}) {
			t.Errorf("site %v has %d routers", s.Keys, len(s.Routers))
		}
	}
}

func TestSiteOptionsNormalized(t *testing.T) {
	o, err := SiteOptions{Login: LoginApp, AllowedIPs: []string{" 10.1.2.3/8", "2001:DB8::1", "10.0.0.0/8"}}.Normalized()
	if err != nil || !slices.Equal(o.AllowedIPs, []string{"10.0.0.0/8", "2001:db8::1"}) {
		t.Errorf("got %v, %v", o.AllowedIPs, err)
	}
	for _, bad := range []SiteOptions{
		{Login: "x"}, {RateLimit: "x"}, {AllowedIPs: []string{"1.2.3"}}, {AllowedIPs: []string{"1.2.3.4/40"}}, {AllowedIPs: []string{""}}, {BlockBots: []AIBotKind{"any"}},
	} {
		if _, err := bad.Normalized(); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func TestSiteOptionsNormalizeBots(t *testing.T) {
	o, err := SiteOptions{BlockBots: []AIBotKind{AIBotUser, AIBotTraining, AIBotUser}}.Normalized()
	if err != nil || !slices.Equal(o.BlockBots, []AIBotKind{AIBotTraining, AIBotUser}) || o.IsZero() || o.HasRules() {
		t.Errorf("got %+v, %v", o, err)
	}
}

func TestSiteCopyNameRoundTrip(t *testing.T) {
	for _, name := range []string{"nextcloud@docker", "my.app-x@file"} {
		if got, ok := OriginalRouter(SiteCopyName(name) + "@file"); !ok || got != name {
			t.Errorf("%s came back as %s, %v", name, got, ok)
		}
	}
	for _, name := range []string{"nextcloud@docker", "janus-site-x.docker@docker", "janus-block@file", ""} {
		if got, ok := OriginalRouter(name); ok || got != name {
			t.Errorf("%q taken for a copy of %q", name, got)
		}
	}
	if !IsBlockRouter("janus-block@file") || !IsBlockRouter("websecure-janus-block@file") || IsBlockRouter("janus-block@docker") {
		t.Error("block router not recognised")
	}
}
