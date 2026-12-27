package storage

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/janus-project/janus/domain"
)

func mustAddBots(t *testing.T, r *SQLiteRepository, visits ...domain.AIBotVisit) {
	t.Helper()
	if err := r.AddAIBotVisits(visits); err != nil {
		t.Fatal(err)
	}
}

func TestAIBotVisits(t *testing.T) {
	r, _ := newTestRepo(t)
	visit := func(ip, bot, router string, n int, c domain.AIBotCheck) domain.AIBotVisit {
		return domain.AIBotVisit{Day: testDay, IP: ip, Bot: bot, Router: router, Requests: n, LastSeen: testDay, Check: c}
	}
	mustAddBots(t, r,
		visit("1.1.1.1", "GPTBot", "a@docker", 3, domain.AIBotConfirmed),
		visit("2.2.2.2", "GPTBot", "b@docker", 5, domain.AIBotNotListed),
		visit("3.3.3.3", "ChatGPT-User", "a@docker", 1, domain.AIBotUnchecked))
	// Without an answer this time, the earlier one stays.
	again := visit("1.1.1.1", "GPTBot", "a@docker", 4, domain.AIBotUnchecked)
	again.Refused = 4
	mustAddBots(t, r, again)

	got, err := r.AIBotSummaries(testDay, testDay)
	if err != nil {
		t.Fatal(err)
	}
	want := []domain.AIBotSummary{
		{Bot: "GPTBot", IPs: 2, Requests: 12, Refused: 4, Confirmed: 7, NotListed: 5, LastSeen: testDay,
			RequestsByRoute: []domain.KeyCount{{Value: "a@docker", Requests: 7}, {Value: "b@docker", Requests: 5}}},
		{Bot: "ChatGPT-User", IPs: 1, Requests: 1, LastSeen: testDay,
			RequestsByRoute: []domain.KeyCount{{Value: "a@docker", Requests: 1}}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("summaries = %+v\nwant %+v", got, want)
	}

	claims, err := r.AIBotClaims(testDay, testDay, []string{"1.1.1.1", "9.9.9.9"})
	if err != nil || !reflect.DeepEqual(claims, map[string][]domain.AIBotClaim{"1.1.1.1": {{Bot: "GPTBot", Check: domain.AIBotConfirmed}}}) {
		t.Errorf("claims = %+v, %v", claims, err)
	}

	if _, err := r.PurgeBefore(testDay.AddDate(0, 0, 1)); err != nil {
		t.Fatal(err)
	}
	if got, _ := r.AIBotSummaries(testDay, testDay); len(got) != 0 {
		t.Errorf("after the purge: %+v", got)
	}
}

func TestListAccessByAIBot(t *testing.T) {
	r, _ := newTestRepo(t)
	routers := map[string]int{"A": 1}
	mustUpsert(t, r,
		record(testDay, "1.1.1.1", 9, 9, 0, 0, routers, testDay, locPT),
		record(testDay, "2.2.2.2", 5, 5, 0, 0, routers, testDay, locRU),
		record(testDay, "3.3.3.3", 1, 1, 0, 0, routers, testDay, locPT))
	mustAddBots(t, r,
		domain.AIBotVisit{Day: testDay, IP: "1.1.1.1", Bot: "GPTBot", Requests: 1, LastSeen: testDay},
		domain.AIBotVisit{Day: testDay, IP: "2.2.2.2", Bot: "ChatGPT-User", Requests: 1, LastSeen: testDay},
		domain.AIBotVisit{Day: daysBefore(3), IP: "3.3.3.3", Bot: "GPTBot", Requests: 1, LastSeen: daysBefore(3)})

	for filter, want := range map[domain.AIBotFilter][]string{
		"":         {"1.1.1.1", "2.2.2.2", "3.3.3.3"},
		"any":      {"1.1.1.1", "2.2.2.2"}, // 3.3.3.3 was a bot outside the period
		"training": {"1.1.1.1"},
		"user":     {"2.2.2.2"},
		"search":   {},
	} {
		q := accessQuery(testDay, testDay)
		q.AIBot = filter
		items, total := mustList(t, r, q)
		assertIPs(t, string(filter), items, want...)
		if total != len(want) {
			t.Errorf("%s: total = %d, want %d", filter, total, len(want))
		}
	}
	q := accessQuery(testDay, testDay)
	q.AIBot, q.Country = "any", "PT"
	items, _ := mustList(t, r, q)
	assertIPs(t, "any in PT", items, "1.1.1.1")
	q.AIBot = "bad"
	if _, _, err := r.ListAccess(q); err == nil {
		t.Error("an unknown filter must be refused")
	}
}

func TestAIBotRowsPerDayAreLimited(t *testing.T) {
	r, _ := newTestRepo(t)
	visits := make([]domain.AIBotVisit, maxAIBotRowsPerDay+10)
	for i := range visits {
		visits[i] = domain.AIBotVisit{Day: testDay, IP: fmt.Sprintf("10.0.%d.%d", i/256, i%256), Bot: "GPTBot", Requests: 1, LastSeen: testDay}
	}
	mustAddBots(t, r, visits...)
	mustAddBots(t, r, visits[0]) // an existing row still adds up
	got, err := r.AIBotSummaries(testDay, testDay)
	if err != nil || got[0].IPs != maxAIBotRowsPerDay || got[0].Requests != maxAIBotRowsPerDay+1 {
		t.Errorf("summaries = %+v, %v", got, err)
	}
}
