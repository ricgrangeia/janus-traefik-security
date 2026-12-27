package app

import (
	"errors"
	"fmt"
	"strings"

	"github.com/janus-project/janus/internal/infrastructure/llm"
	"github.com/janus-project/janus/internal/infrastructure/storage"
)

// ConsultService performs on-demand AI executive summaries over audit history.
type ConsultService struct {
	client *llm.Client
	repo   storage.Store
}

// NewConsultService creates a ConsultService. Both arguments are required.
func NewConsultService(client *llm.Client, repo storage.Store) *ConsultService {
	return &ConsultService{client: client, repo: repo}
}

// ExecutiveSummary sends the full audit history to Janus-AI and returns a
// 3-paragraph strategic summary. usage tells whether it was cut short. Returns an error if
// history is empty, the LLM call fails or the reply is empty.
func (s *ConsultService) ExecutiveSummary() (summary string, usage llm.Usage, err error) {
	history := s.repo.History()
	if len(history) == 0 {
		return "", usage, fmt.Errorf("no audit history available yet — run at least one AI audit first")
	}

	ctx := llm.BuildConsultContext(history)
	reply, usage, err := s.client.Chat(llm.ConsultPrompt, ctx)
	if err != nil {
		return "", usage, fmt.Errorf("LLM consult: %w", err)
	}
	if strings.TrimSpace(reply) == "" {
		return "", usage, llm.ExplainBadReply(errors.New("no summary"), reply, usage)
	}
	return reply, usage, nil
}
