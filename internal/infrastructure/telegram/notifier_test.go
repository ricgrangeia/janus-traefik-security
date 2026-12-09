package telegram

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/janus-project/janus/domain"
)

func sampleDigest() domain.DailyDigest {
	ip := func(addr, cc, org string, req int, v domain.Verdict) domain.IPAccessSummary {
		return domain.IPAccessSummary{
			IP: addr, Requests: req,
			Location:       domain.IPLocation{CountryCode: cc, ASNOrg: org},
			Classification: domain.Classification{Verdict: v},
		}
	}
	return domain.DailyDigest{
		Day: time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC), IPs: 1234, Requests: 56789,
		IPsByVerdict: map[domain.Verdict]int{domain.VerdictHostile: 12, domain.VerdictSuspicious: 34, domain.VerdictUnknown: 900},
		TopCountries: []domain.CountryAccess{
			{CountryCode: "CN", CountryName: "China", IPs: 5, Requests: 1200},
			{CountryCode: "RU", CountryName: "Russia", IPs: 3, Requests: 300},
		},
		TopIPs: []domain.IPAccessSummary{
			ip("203.0.113.10", "CN", "Chinanet", 120, domain.VerdictHostile),
			ip("192.0.2.1", "", "", 40, domain.VerdictSuspicious),
		},
		BlockedIPs:   []string{"203.0.113.10", "198.51.100.7", "192.0.2.1"},
		BlockedTotal: 5,
	}
}

func TestFormatDailyDigest(t *testing.T) {
	text := formatDailyDigest(sampleDigest())
	want := []string{
		"📊 *Janus daily digest* · 2026-12-07 (UTC)\n",
		"IPs: 1234 · Requests: 56789\n",
		"HOSTILE: 12 · SUSPICIOUS: 34\n",
		"*Top countries (malicious IPs)*\n1. China (CN) · 5 IPs · 1200 req\n2. Russia (RU) · 3 IPs · 300 req\n",
		"*Top malicious IPs*\n1. 203.0.113.10 · CN · Chinanet · 120 req · HOSTILE\n2. 192.0.2.1 · 40 req · SUSPICIOUS\n",
		"*Blocked that day:* 5\n203.0.113.10, 198.51.100.7, 192.0.2.1 (+2 more)",
	}
	last := -1
	for _, w := range want {
		i := strings.Index(text, w)
		if i < 0 {
			t.Fatalf("digest lacks %q:\n%s", w, text)
		}
		if i < last {
			t.Errorf("%q is out of order:\n%s", w, text)
		}
		last = i
	}
	if strings.Contains(text, "UNKNOWN") {
		t.Errorf("digest lists a non-malicious verdict:\n%s", text)
	}
}

func TestFormatDailyDigestEscapesExternalValues(t *testing.T) {
	d := sampleDigest()
	d.TopCountries = []domain.CountryAccess{{CountryCode: "CI", CountryName: "Côte_d*Ivoire", IPs: 1, Requests: 1}}
	d.TopIPs = []domain.IPAccessSummary{{
		IP: "1.2.3.4_x", Requests: 1,
		Location:       domain.IPLocation{CountryCode: "CI", ASNOrg: "Evil`[Corp]_*"},
		Classification: domain.Classification{Verdict: domain.VerdictHostile},
	}}
	d.BlockedIPs = []string{"1.2.3.4_x", `a\b`}
	text := formatDailyDigest(d)

	for _, w := range []string{`Côte\_d\*Ivoire`, "Evil\\`\\[Corp]\\_\\*", `1.2.3.4\_x, a\b`} {
		if !strings.Contains(text, w) {
			t.Errorf("digest lacks escaped %q:\n%s", w, text)
		}
	}
	if strings.Contains(text, `\\`) {
		t.Errorf("backslash escaped; legacy Markdown shows it twice:\n%s", text)
	}
	for i, r := range text {
		if r == '`' && (i == 0 || text[i-1] != '\\') {
			t.Errorf("unescaped backtick at %d:\n%s", i, text)
		}
	}
}

func TestFormatDailyDigestEmpty(t *testing.T) {
	text := formatDailyDigest(domain.DailyDigest{})
	for _, w := range []string{
		"*Top countries (malicious IPs)*\n—\n",
		"*Top malicious IPs*\n—\n",
		"*Blocked that day:* 0\n—",
		"HOSTILE: 0 · SUSPICIOUS: 0",
	} {
		if !strings.Contains(text, w) {
			t.Errorf("empty digest lacks %q:\n%s", w, text)
		}
	}
}

func TestSendDailyDigest(t *testing.T) {
	d := sampleDigest()
	var (
		gotPath, gotMethod string
		got                sendMessageReq
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotMethod = r.URL.Path, r.Method
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decode body: %v", err)
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	n := NewNotifier("test-token", "42").WithBaseURL(srv.URL + "/")
	if err := n.SendDailyDigest(d); err != nil {
		t.Fatalf("SendDailyDigest: %v", err)
	}
	if gotMethod != http.MethodPost || gotPath != "/bottest-token/sendMessage" {
		t.Errorf("request = %s %s, want POST /bottest-token/sendMessage", gotMethod, gotPath)
	}
	if got.ChatID != "42" || got.ParseMode != "Markdown" || got.Text != formatDailyDigest(d) {
		t.Errorf("payload = %+v", got)
	}
}

func TestSendDailyDigestHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	if err := NewNotifier("test-token", "42").WithBaseURL(srv.URL).SendDailyDigest(sampleDigest()); err == nil {
		t.Error("SendDailyDigest with HTTP 500: err = nil, want an error")
	}
}

func TestSendDailyDigestTransportErrorHidesToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Close()

	err := NewNotifier("secret-token", "42").WithBaseURL(srv.URL).SendDailyDigest(sampleDigest())
	if err == nil {
		t.Fatal("SendDailyDigest to a closed server: err = nil, want an error")
	}
	if strings.Contains(err.Error(), "secret-token") {
		t.Errorf("error leaks the bot token: %v", err)
	}
}

func sampleSpikeAlert() domain.SpikeAlert {
	return domain.SpikeAlert{
		Dimension: domain.TrafficDimensionCountry, Key: "RU", Label: "Russia",
		Hour:     time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC),
		Requests: 250, Baseline: 10,
		At: time.Date(2026, 12, 8, 10, 5, 0, 0, time.UTC),
	}
}

func TestFormatSpikeAlert(t *testing.T) {
	country := sampleSpikeAlert()
	asn := sampleSpikeAlert()
	asn.Dimension, asn.Key, asn.Label = domain.TrafficDimensionASN, "12389", "Rostelecom"
	noLabel := sampleSpikeAlert()
	noLabel.Label = ""
	cases := []struct {
		name string
		in   domain.SpikeAlert
		want string
	}{
		{"country", country, "📈 *Traffic spike*\nCountry: Russia (RU)\nRequests since 10:00 UTC: 250\nSame hour, 7-day average: 10.0"},
		{"operator", asn, "📈 *Traffic spike*\nOperator: Rostelecom (AS12389)\nRequests since 10:00 UTC: 250\nSame hour, 7-day average: 10.0"},
		{"no label", noLabel, "📈 *Traffic spike*\nCountry: RU\nRequests since 10:00 UTC: 250\nSame hour, 7-day average: 10.0"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := formatSpikeAlert(c.in); got != c.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, c.want)
			}
		})
	}
}

func TestFormatSpikeAlertEscapesLabel(t *testing.T) {
	a := sampleSpikeAlert()
	a.Dimension, a.Key, a.Label = domain.TrafficDimensionASN, "12389", "<b>Evil</b>_[x]*"
	if text := formatSpikeAlert(a); !strings.Contains(text, `Operator: <b>Evil</b>\_\[x]\* (AS12389)`) {
		t.Errorf("label not escaped:\n%s", text)
	}
}

func TestSendSpikeAlert(t *testing.T) {
	a := sampleSpikeAlert()
	var (
		gotPath, gotMethod string
		got                sendMessageReq
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotMethod = r.URL.Path, r.Method
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decode body: %v", err)
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	if err := NewNotifier("test-token", "42").WithBaseURL(srv.URL + "/").SendSpikeAlert(a); err != nil {
		t.Fatalf("SendSpikeAlert: %v", err)
	}
	if gotMethod != http.MethodPost || gotPath != "/bottest-token/sendMessage" {
		t.Errorf("request = %s %s, want POST /bottest-token/sendMessage", gotMethod, gotPath)
	}
	if got.ChatID != "42" || got.ParseMode != "Markdown" || got.Text != formatSpikeAlert(a) {
		t.Errorf("payload = %+v", got)
	}
}
