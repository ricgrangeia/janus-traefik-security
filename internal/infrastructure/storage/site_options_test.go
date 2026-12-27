package storage

import (
	"reflect"
	"testing"

	"github.com/janus-project/janus/domain"
)

func TestSiteOptionsReplaceAndForget(t *testing.T) {
	r, _ := newTestRepo(t)
	want := domain.SiteOptions{Login: domain.LoginApp, RateLimit: domain.RateRelaxed, AllowedIPs: []string{"10.0.0.0/8", "2001:db8::1"}, TrapPath: "/backup/", BlockBots: []domain.AIBotKind{domain.AIBotTraining, domain.AIBotUser}}
	for _, o := range []domain.SiteOptions{{Login: domain.LoginPublic}, want} {
		if err := r.SaveSiteOptions([]string{"a.test", "b.test"}, o); err != nil {
			t.Fatal(err)
		}
	}
	got, err := r.SiteOptions()
	if err != nil || len(got) != 2 || !reflect.DeepEqual(got["a.test"], want) || !reflect.DeepEqual(got["b.test"], want) {
		t.Errorf("got %+v, %v", got, err)
	}
	if err := r.SaveSiteOptions([]string{"a.test", "b.test"}, domain.SiteOptions{}); err != nil {
		t.Fatal(err)
	}
	if got, _ := r.SiteOptions(); len(got) != 0 {
		t.Errorf("still stored: %+v", got)
	}
}
