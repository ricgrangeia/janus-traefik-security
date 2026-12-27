package app

import (
	"context"
	"log/slog"
	"time"

	"github.com/janus-project/janus/domain"
)

// aiBotQueue is how many analyzer cycles may wait while a list of addresses is being read.
const aiBotQueue = 30

// AIBotCheckFunc compares the address of a visitor with the ones published for the bot.
type AIBotCheckFunc func(ctx context.Context, bot domain.AIBot, ip string) domain.AIBotCheck

// AIBotService records who claims to be an AI bot and whether its address agrees.
type AIBotService struct {
	repo  domain.AIBotRepository
	check AIBotCheckFunc
	now   func() time.Time
	queue chan []domain.AIBotVisit
}

// NewAIBotService returns a service; Run must be started for Record to have effect.
func NewAIBotService(repo domain.AIBotRepository, check AIBotCheckFunc) *AIBotService {
	return &AIBotService{repo: repo, check: check, now: time.Now, queue: make(chan []domain.AIBotVisit, aiBotQueue)}
}

// Record queues the bots of one analyzer cycle. It never waits: the check may use the network,
// and the analyzer also feeds the automatic blocking.
func (s *AIBotService) Record(batch []domain.IPDayTraffic) {
	var visits []domain.AIBotVisit
	for _, t := range batch {
		for hit, n := range t.AIBots {
			v := domain.AIBotVisit{Day: t.Day, IP: t.IP, Bot: hit.Bot, Router: hit.Router, Requests: n, LastSeen: t.LastSeen}
			if hit.Refused {
				v.Refused = n
			}
			visits = append(visits, v)
		}
	}
	if len(visits) == 0 {
		return
	}
	select {
	case s.queue <- visits:
	default:
		slog.Warn("declared AI bots: too many cycles waiting, one dropped", "visits", len(visits))
	}
}

// Run checks and stores what Record queues. Blocks until ctx is cancelled.
func (s *AIBotService) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case visits := <-s.queue:
			s.store(ctx, visits)
		}
	}
}

func (s *AIBotService) store(ctx context.Context, visits []domain.AIBotVisit) {
	for i, v := range visits {
		if bot, ok := domain.AIBotByName(v.Bot); ok {
			visits[i].Check = s.check(ctx, bot, v.IP)
		}
	}
	if err := s.repo.AddAIBotVisits(visits); err != nil {
		slog.Warn("declared AI bots: write failed", "visits", len(visits), "err", err)
	}
}

// Summaries returns the bots seen in the period ending today (UTC), busiest first.
func (s *AIBotService) Summaries(period domain.AccessPeriod) ([]domain.AIBotSummary, error) {
	now := s.now()
	return s.repo.AIBotSummaries(period.FirstDay(now), domain.DayOf(now))
}

// Claims returns the bots that each of ips claimed to be in the period.
func (s *AIBotService) Claims(from, to time.Time, ips []string) (map[string][]domain.AIBotClaim, error) {
	return s.repo.AIBotClaims(from, to, ips)
}
