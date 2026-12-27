package app

import (
	"context"
	"testing"
	"time"

	"github.com/janus-project/janus/domain"
)

type fakeAIBotRepo struct {
	domain.AIBotRepository
	added chan []domain.AIBotVisit
}

func (f *fakeAIBotRepo) AddAIBotVisits(v []domain.AIBotVisit) error { f.added <- v; return nil }

func TestAIBotServiceChecksWithoutHoldingTheAnalyzer(t *testing.T) {
	repo := &fakeAIBotRepo{added: make(chan []domain.AIBotVisit, 1)}
	release := make(chan struct{})
	s := NewAIBotService(repo, func(_ context.Context, bot domain.AIBot, ip string) domain.AIBotCheck {
		<-release // a slow list
		if bot.Name == "GPTBot" && ip == "1.1.1.1" {
			return domain.AIBotConfirmed
		}
		return domain.AIBotNotListed
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx)

	traffic := domain.IPDayTraffic{Day: domain.DayOf(time.Now()), IP: "1.1.1.1"}
	s.Record([]domain.IPDayTraffic{traffic}) // no bot: nothing to store
	traffic.AddAIBot(domain.AIBotHit{Bot: "GPTBot", Router: "web"})
	traffic.AddAIBot(domain.AIBotHit{Bot: "GPTBot", Router: "web"})
	done := make(chan struct{})
	go func() {
		for range aiBotQueue + 5 { // more than fits in the queue
			s.Record([]domain.IPDayTraffic{traffic})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Record waited for the check")
	}
	close(release)
	got := <-repo.added
	if len(got) != 1 || got[0].Requests != 2 || got[0].Router != "web" || got[0].Check != domain.AIBotConfirmed {
		t.Errorf("stored %+v", got)
	}
}
