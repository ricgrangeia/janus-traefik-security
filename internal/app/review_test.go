package app

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/janus-project/janus/internal/infrastructure/llm"
	"github.com/janus-project/janus/internal/infrastructure/logs"
)

func TestBanReviewNeverLiftsManualBlock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"{\"verdict\":\"B\",\"reasoning\":\"silent\"}"}}]}`))
	}))
	defer srv.Close()

	shield := newTestShield(t)
	const ip = "198.51.100.7"
	if err := shield.BlockIP(ip); err != nil {
		t.Fatal(err)
	}
	tailer := logs.NewAccessLogTailer(filepath.Join(t.TempDir(), "access.log"), time.Second)
	w := NewBanReviewWorker(shield, tailer, llm.NewClient(srv.URL, "m", ""), time.Minute)
	w.reviewOne(ip)

	if v, ok := w.GetVerdict(ip); !ok || v.Verdict != "B" {
		t.Fatalf("verdict = %+v, %v; want B stored as advice", v, ok)
	}
	if !shield.IsBlocked(ip) {
		t.Error("the AI review lifted a permanent manual block")
	}
}
