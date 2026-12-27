package app

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/janus-project/janus/internal/infrastructure/llm"
	"github.com/janus-project/janus/internal/infrastructure/storage"
)

func TestCutSummaryIsReported(t *testing.T) {
	reply := `{"choices":[{"message":{"content":"The posture is"},"finish_reason":"length"}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(reply))
	}))
	defer srv.Close()
	repo := storage.NewRepository(filepath.Join(t.TempDir(), "history.json"))
	repo.Save(storage.AuditSummary{Timestamp: time.Now()})
	s := NewConsultService(llm.NewClient(srv.URL, "m", ""), repo)
	if summary, usage, err := s.ExecutiveSummary(); err != nil || summary == "" || !usage.Truncated {
		t.Errorf("%q, %+v, %v", summary, usage, err)
	}
	reply = `{"choices":[{"message":{"content":""},"finish_reason":"length"}]}`
	if _, _, err := s.ExecutiveSummary(); err == nil {
		t.Error("an empty summary must be an error")
	}
}
