package llm

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/janus-project/janus/domain"
)

func TestMaxTokensIsSentAndAllowsMoreTime(t *testing.T) {
	var got chatRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}]}`))
	}))
	defer srv.Close()
	for n, timeout := range map[int]time.Duration{DefaultMaxTokens: replyTimeout, 8192: 2 * replyTimeout, 1024: replyTimeout, 131072: maxReplyTimeout} {
		c := NewClient(srv.URL, "m", "").WithMaxTokens(n)
		if _, _, err := c.Chat("s", "u"); err != nil {
			t.Fatal(err)
		}
		if got.MaxTokens != n || c.httpClient.Timeout != timeout {
			t.Errorf("%d: sent %d, timeout %v", n, got.MaxTokens, c.httpClient.Timeout)
		}
	}
}

func TestServerErrorIsExplained(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("{\"message\":\n \"maximum context length is 8192 tokens\"}" + strings.Repeat("é", 1000)))
	}))
	defer srv.Close()
	_, _, err := NewClient(srv.URL, "m", "").Chat("s", "u")
	if err == nil || !strings.Contains(err.Error(), `HTTP 400: {"message": "maximum context length is 8192 tokens"}`) || len([]rune(err.Error())) > maxErrorDetail+40 {
		t.Errorf("err = %v", err)
	}
}

func TestUnusableReplyIsExplained(t *testing.T) {
	for name, tc := range map[string]struct{ content, finish, want string }{
		"cut":       {`{"summary":"a`, "length", "cut short"},
		"reasoning": {"", "length", "without answering"},
		"empty":     {"", "stop", "empty reply"},
		"prose":     {"I cannot do that", "stop", "no JSON object found"},
		"good":      {`{"summary":"a"}`, "stop", ""},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{
					"message": map[string]string{"content": tc.content}, "finish_reason": tc.finish,
				}}})
			}))
			defer srv.Close()
			report, err := NewAnalyst(NewClient(srv.URL, "m", ""), "", nil).Analyze(domain.AuditReport{}, domain.NetworkSnapshot{})
			if tc.want == "" {
				if err != nil || report.AIInsights.Fallback {
					t.Errorf("err = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(report.AIInsights.Correlations[0], tc.want) {
				t.Errorf("err = %v, shown = %v", err, report.AIInsights.Correlations)
			}
		})
	}
}
