// Package llm provides the infrastructure adapter for a vLLM server
// exposing an OpenAI-compatible chat completions API.
package llm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	// DefaultMaxTokens is the most the model may write in one reply, unless configured.
	DefaultMaxTokens = 4096
	// replyTimeout is enough for a slow server to write DefaultMaxTokens.
	replyTimeout = 5 * time.Minute
	// maxReplyTimeout keeps a server that hangs from stopping the AI jobs for hours.
	maxReplyTimeout = 15 * time.Minute
	maxErrorDetail  = 300 // characters of the server's own explanation
)

// Client talks to a vLLM server's OpenAI-compatible /v1/chat/completions endpoint.
type Client struct {
	baseURL    string
	model      string
	apiKey     string // sent as "Authorization: Bearer <key>"; empty = no header
	maxTokens  int    // most the model may write in one reply
	httpClient *http.Client
}

// NewClient creates a Client. baseURL should be the vLLM server root
// (e.g. "http://vllm:8000"), model the deployed model name (e.g. "qwen2.5-7b-instruct"),
// apiKey the Bearer token (empty string disables the header).
func NewClient(baseURL, model, apiKey string) *Client {
	return &Client{
		baseURL:   strings.TrimRight(baseURL, "/"),
		model:     model,
		apiKey:    apiKey,
		maxTokens: DefaultMaxTokens,
		httpClient: &http.Client{
			Timeout: replyTimeout,
		},
	}
}

// WithMaxTokens changes how much the model may write in one reply, and allows longer
// replies more time.
func (c *Client) WithMaxTokens(n int) *Client {
	c.maxTokens = n
	c.httpClient.Timeout = min(max(replyTimeout, replyTimeout*time.Duration(n)/DefaultMaxTokens), maxReplyTimeout)
	return c
}

// Ping returns true if the vLLM server is reachable.
func (c *Client) Ping() bool {
	resp, err := c.httpClient.Get(c.baseURL + "/health")
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// Chat sends a system + user message pair and returns the assistant reply
// along with token usage statistics.
func (c *Client) Chat(systemPrompt, userContent string) (reply string, usage Usage, err error) {
	reqBody := chatRequest{
		Model: c.model,
		Messages: []message{
			{Role: "system", Content: systemPrompt},
			{Role: "user", Content: userContent},
		},
		Temperature:        0.1, // low temperature for deterministic security analysis
		MaxTokens:          c.maxTokens,
		ChatTemplateKwargs: map[string]bool{"enable_thinking": false},
	}

	body, err := json.Marshal(reqBody)
	if err != nil {
		return "", Usage{}, fmt.Errorf("marshal request: %w", err)
	}

	req, err := http.NewRequest(http.MethodPost, c.baseURL+"/v1/chat/completions", bytes.NewReader(body))
	if err != nil {
		return "", Usage{}, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", Usage{}, fmt.Errorf("POST /v1/chat/completions: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", Usage{}, fmt.Errorf("vLLM returned HTTP %d%s", resp.StatusCode, errorDetail(resp.Body))
	}

	var chatResp chatResponse
	if err := json.NewDecoder(resp.Body).Decode(&chatResp); err != nil {
		return "", Usage{}, fmt.Errorf("decode response: %w", err)
	}
	if len(chatResp.Choices) == 0 {
		return "", Usage{}, fmt.Errorf("vLLM returned no choices")
	}

	first := chatResp.Choices[0]
	chatResp.Usage.Truncated = first.FinishReason == "length"
	return first.Message.Content, chatResp.Usage, nil
}

// errorDetail returns the start of an error response on one line, which usually says what is
// wrong, such as a question and reply that do not fit in the context of the model.
func errorDetail(body io.Reader) string {
	data, _ := io.ReadAll(io.LimitReader(body, 4*maxErrorDetail)) // up to 4 bytes per character
	text := []rune(strings.Join(strings.Fields(strings.ToValidUTF8(string(data), "")), " "))
	if len(text) == 0 {
		return ""
	}
	if len(text) > maxErrorDetail {
		text = append(text[:maxErrorDetail], '…')
	}
	return ": " + string(text)
}

// ExplainBadReply adds to err, from reading a JSON reply, why the reply was unusable.
func ExplainBadReply(err error, reply string, usage Usage) error {
	switch {
	case strings.TrimSpace(reply) == "" && usage.Truncated:
		return fmt.Errorf("the model used all its tokens (%d) without answering, probably on reasoning: %w", usage.CompletionTokens, err)
	case strings.TrimSpace(reply) == "":
		return fmt.Errorf("the model sent an empty reply: %w", err)
	case usage.Truncated:
		return fmt.Errorf("the reply was cut short at %d tokens, see VLLM_MAX_TOKENS: %w", usage.CompletionTokens, err)
	}
	return err
}

// ── OpenAI-compatible request / response DTOs ─────────────────────────────

type chatRequest struct {
	Model       string    `json:"model"`
	Messages    []message `json:"messages"`
	Temperature float64   `json:"temperature"`
	MaxTokens   int       `json:"max_tokens"`
	// ChatTemplateKwargs disables the model's "thinking" step (Qwen3-style
	// reasoning template). Without this, a reasoning-capable backend can
	// spend the entire MaxTokens budget on reasoning_content and return an
	// empty content field, which ParseResponse then fails to parse as JSON.
	ChatTemplateKwargs map[string]bool `json:"chat_template_kwargs,omitempty"`
}

type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatResponse struct {
	ID      string   `json:"id"`
	Choices []choice `json:"choices"`
	Usage   Usage    `json:"usage"`
}

type choice struct {
	Message      message `json:"message"`
	FinishReason string  `json:"finish_reason"` // "length" = cut at a token limit
}

// Usage is exported so the analyst can surface it in domain.AIInsights.
type Usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`

	Truncated bool `json:"-"` // the reply stopped at a token limit
}
