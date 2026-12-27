package domain

import "testing"

func TestTrapPath(t *testing.T) {
	for in, want := range map[string]string{
		"": "", " / ": "", "backup": "/backup/", "/backup": "/backup/", "/old/site.bak/": "/old/site.bak/",
	} {
		o, err := SiteOptions{TrapPath: in}.Normalized()
		if err != nil || o.TrapPath != want {
			t.Errorf("%q: got %q, %v", in, o.TrapPath, err)
		}
	}
	for _, in := range []string{"/.well-known/", "/a/../b", "/a`) || Path(`/", "/a b/", "/a//b/", "/a?b"} {
		if _, err := (SiteOptions{TrapPath: in}).Normalized(); err == nil {
			t.Errorf("%q was accepted", in)
		}
	}
	if (SiteOptions{TrapPath: "/backup/"}).IsZero() {
		t.Error("a site with only a trap would be forgotten")
	}
}
