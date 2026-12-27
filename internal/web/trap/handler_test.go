package trap

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/janus-project/janus/domain"
	"github.com/janus-project/janus/internal/app"
	"github.com/janus-project/janus/internal/infrastructure/storage"
)

const traefikIP = "10.0.0.2"

type alerts chan domain.TrapVisit

func (a alerts) SendTrapAlert(v domain.TrapVisit) error { a <- v; return nil }

func newTestTrap(t *testing.T) (Handler, alerts) {
	t.Helper()
	repo, err := storage.NewSQLiteRepository(filepath.Join(t.TempDir(), "janus.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.SaveSiteOptions([]string{"app.test"}, domain.SiteOptions{TrapPath: "/backup/"}); err != nil {
		t.Fatal(err)
	}
	sent := make(alerts, 10)
	return Handler{
		Service:   app.NewTrapService(repo, repo, 90).WithNotifier(sent),
		IsTraefik: func(ip string) bool { return ip == traefikIP },
	}, sent
}

func get(h http.Handler, peer, forwarded, path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "https://app.test"+path, nil)
	r.RemoteAddr = peer + ":1234"
	r.Header.Set("X-Forwarded-For", forwarded)
	r.Header.Set("User-Agent", "agent/1.0")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

var words = regexp.MustCompile(`<td>(\w+)</td>`)

// solve follows the instruction of the page.
func solve(t *testing.T, page string) string {
	t.Helper()
	m := words.FindAllStringSubmatch(page, -1)
	if len(m) != 2 {
		t.Fatalf("no words in %s", page)
	}
	return "/backup/" + m[1][1] + "-" + m[0][1]
}

func visits(t *testing.T, h Handler) map[string]domain.TrapVisit {
	t.Helper()
	list, err := h.Service.Visits(30, 100)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]domain.TrapVisit{}
	for _, v := range list {
		out[v.IP] = v
	}
	return out
}

func TestFollowingTheInstructionIsReportedOnce(t *testing.T) {
	h, sent := newTestTrap(t)
	page := get(h, traefikIP, "203.0.113.1", "/backup").Body.String()
	target := solve(t, page)
	if strings.Contains(page, strings.TrimPrefix(target, "/backup/")) {
		t.Error("the page gives the address away")
	}
	if len(visits(t, h)) != 1 || len(sent) != 0 {
		t.Fatal("opening the page is a visit without an alert")
	}
	for range 3 {
		if w := get(h, traefikIP, "203.0.113.1", target); w.Code != http.StatusOK {
			t.Fatalf("status %d", w.Code)
		}
	}
	select {
	case v := <-sent:
		if v.IP != "203.0.113.1" || v.Host != "app.test" {
			t.Errorf("alert %+v", v)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no alert")
	}
	time.Sleep(50 * time.Millisecond)
	h.Service.View(app.TrapRequest{IP: "203.0.113.1", Host: "app.test", Path: "/backup/", UserAgent: "another"})
	if v := visits(t, h)["203.0.113.1"]; len(sent) != 0 || v.SolvedAt.IsZero() || v.Visits != 2 || v.UserAgent != "agent/1.0" {
		t.Errorf("%d more alerts, visit %+v", len(sent), v)
	}
}

func TestCodeOpenedByAnotherAddress(t *testing.T) {
	h, sent := newTestTrap(t)
	target := solve(t, get(h, traefikIP, "203.0.113.1", "/backup/").Body.String())
	if w := get(h, traefikIP, "198.51.100.9", target); w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	time.Sleep(50 * time.Millisecond)
	got := visits(t, h)
	owner := got["203.0.113.1"]
	if _, accused := got["198.51.100.9"]; accused || owner.OpenedBy != "198.51.100.9" || !owner.SolvedAt.IsZero() || len(sent) != 0 {
		t.Errorf("visits %+v, %d alerts", got, len(sent))
	}
}

func TestOnlyTheTrapIsServedAndOnlyToTraefik(t *testing.T) {
	h, _ := newTestTrap(t)
	for _, path := range []string{"/", "/login.html", "/api/status", "/api/v1/trap", "/auth", "/other/", "/backup/db.sql", "/backup/aaaaa-bbbbb", "/backup/../api/status"} {
		if w := get(h, traefikIP, "203.0.113.1", path); w.Code != http.StatusNotFound {
			t.Errorf("%s: status %d", path, w.Code)
		}
	}
	if w := get(h, "10.0.0.7", "203.0.113.1", "/backup/"); w.Code != http.StatusNotFound {
		t.Errorf("another container: status %d", w.Code)
	}
	get(h, traefikIP, "192.0.2.66, 203.0.113.5", "/backup/")
	if _, ok := visits(t, h)["203.0.113.5"]; !ok || len(visits(t, h)) != 1 {
		t.Errorf("a forged address was believed: %+v", visits(t, h))
	}
}
