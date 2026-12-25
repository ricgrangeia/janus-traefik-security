package llm

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-project/janus/domain"
)

func TestAnalyzeDiscardsInventedIP(t *testing.T) {
	var prompt string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		prompt = string(body)
		reply := `{"severity":10,"aggressivity_analysis":[
			{"service_name":"a","assessment":"bot_scan","suspected_ip":"203.0.113.9"},
			{"service_name":"b","assessment":"bot_scan","suspected_ip":"198.51.100.1"}]}`
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]string{"role": "assistant", "content": reply}}},
		})
	}))
	defer srv.Close()

	analyst := NewAnalyst(NewClient(srv.URL, "m", ""), "test", nil).WithSuspects(func() []domain.SuspectIP {
		return []domain.SuspectIP{{IP: "198.51.100.1", Hits: 50, ErrorRate: 0.9, TopRouter: "b@docker"}}
	})
	report, err := analyst.Analyze(domain.AuditReport{}, domain.NetworkSnapshot{})
	if err != nil {
		t.Fatal(err)
	}
	alerts := report.AIInsights.AggressivityAlerts
	if len(alerts) != 2 || alerts[0].SuspectedIP != "" || alerts[1].SuspectedIP != "198.51.100.1" {
		t.Errorf("alerts = %+v, want the invented IP dropped and the logged one kept", alerts)
	}
	if !strings.Contains(prompt, "198.51.100.1: 50 requests, 90% errors") {
		t.Error("suspects missing from the prompt")
	}
}
