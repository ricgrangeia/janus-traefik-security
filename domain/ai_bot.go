package domain

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// AIBotKind is what a company says its bot collects pages for.
type AIBotKind string

const (
	AIBotTraining AIBotKind = "training" // may be used to train models
	AIBotSearch   AIBotKind = "search"   // indexed to answer searches
	AIBotUser     AIBotKind = "user"     // fetched because a person asked
)

// AIBot is a bot that says who it is in the user agent.
type AIBot struct {
	Name    string // text looked for in the user agent
	Company string
	Kind    AIBotKind
	// RangesURL is where the company publishes the addresses of the bot; empty when it does not.
	RangesURL string
}

// aiBots follows the documentation of each company (checked on 2026-12-27). The first match wins.
var aiBots = []AIBot{
	{"GPTBot", "OpenAI", AIBotTraining, "https://openai.com/gptbot.json"},
	{"OAI-SearchBot", "OpenAI", AIBotSearch, "https://openai.com/searchbot.json"},
	{"ChatGPT-User", "OpenAI", AIBotUser, "https://openai.com/chatgpt-user.json"},
	{"ClaudeBot", "Anthropic", AIBotTraining, "https://claude.com/crawling/bots.json"},
	{"Claude-SearchBot", "Anthropic", AIBotSearch, "https://claude.com/crawling/bots.json"},
	// Runs on the computer of its user, so its address is never on the list of the company.
	// It also says "Claude-User" and must come first.
	{"claude-code", "Anthropic", AIBotUser, ""},
	{"Claude-User", "Anthropic", AIBotUser, "https://claude.com/crawling/bots.json"},
	{"PerplexityBot", "Perplexity", AIBotSearch, "https://www.perplexity.ai/perplexitybot.json"},
	{"Perplexity-User", "Perplexity", AIBotUser, "https://www.perplexity.ai/perplexity-user.json"},
	{"MistralAI-Training", "Mistral", AIBotTraining, ""},
	{"MistralAI-Index", "Mistral", AIBotSearch, "https://mistral.ai/mistralai-index-ips.json"},
	{"MistralAI-User", "Mistral", AIBotUser, "https://mistral.ai/mistralai-user-ips.json"},
	{"Amazonbot", "Amazon", AIBotTraining, "https://amzndevresources.com/amazonbot/amazonbot-ip-addresses.json"},
	{"Amzn-SearchBot", "Amazon", AIBotSearch, "https://amzndevresources.com/amazonbot/searchbot-ip-addresses.json"},
	{"Amzn-User", "Amazon", AIBotUser, "https://amzndevresources.com/amazonbot/amznuser-ip-addresses.json"},
	{"meta-externalagent", "Meta", AIBotTraining, ""},
	{"meta-webindexer", "Meta", AIBotSearch, ""},
	{"meta-externalfetcher", "Meta", AIBotUser, ""},
	{"Google-Agent", "Google", AIBotUser, "https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json"},
	{"Google-GeminiNotebook", "Google", AIBotUser, ""},
	{"DuckAssistBot", "DuckDuckGo", AIBotSearch, "https://duckduckgo.com/duckassistbot.json"},
	{"CCBot", "Common Crawl", AIBotTraining, "https://index.commoncrawl.org/ccbot.json"},
	{"Bytespider", "ByteDance", AIBotTraining, ""},
}

// AIBotKinds returns every kind, in the order they are shown and stored.
func AIBotKinds() []AIBotKind { return []AIBotKind{AIBotTraining, AIBotSearch, AIBotUser} }

// AIBotNames returns the bots of any of kinds.
func AIBotNames(kinds []AIBotKind) []string {
	var out []string
	for _, b := range aiBots {
		if slices.Contains(kinds, b.Kind) {
			out = append(out, b.Name)
		}
	}
	return out
}

// normalizeAIBotKinds refuses unknown kinds and returns the others once each, in order.
func normalizeAIBotKinds(kinds []AIBotKind) ([]AIBotKind, error) {
	var out []AIBotKind
	for _, k := range AIBotKinds() {
		if slices.Contains(kinds, k) {
			out = append(out, k)
		}
	}
	for _, k := range kinds {
		if !slices.Contains(out, k) {
			return nil, fmt.Errorf("unknown kind of AI bot %q", k)
		}
	}
	return out, nil
}

// DetectAIBot returns the bot that ua claims to be. Anyone can write any user agent.
// It needs the whole text: some bots only say their name after 120 characters.
func DetectAIBot(ua string) (AIBot, bool) {
	ua = strings.ToLower(ua)
	for _, b := range aiBots {
		if containsWord(ua, strings.ToLower(b.Name)) {
			return b, true
		}
	}
	return AIBot{}, false
}

// AIBotByName returns the known bot with exactly this name.
func AIBotByName(name string) (AIBot, bool) {
	for _, b := range aiBots {
		if b.Name == name {
			return b, true
		}
	}
	return AIBot{}, false
}

// containsWord reports whether word is in s without a letter, digit or hyphen next to it.
func containsWord(s, word string) bool {
	for from := 0; ; {
		i := strings.Index(s[from:], word)
		if i < 0 {
			return false
		}
		start := from + i
		end := start + len(word)
		if (start == 0 || !isWordByte(s[start-1])) && (end == len(s) || !isWordByte(s[end])) {
			return true
		}
		from = start + 1
	}
}

func isWordByte(c byte) bool {
	return c == '-' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}

// AIBotFilter limits the access list to the IPs of declared AI bots: any of them, or one kind.
type AIBotFilter string

// AIBotAny selects every declared AI bot. An empty filter selects every IP.
const AIBotAny AIBotFilter = "any"

// ParseAIBotFilter accepts "any" or the name of a kind.
func ParseAIBotFilter(s string) (AIBotFilter, bool) {
	switch s {
	case string(AIBotAny), string(AIBotTraining), string(AIBotSearch), string(AIBotUser):
		return AIBotFilter(s), true
	}
	return "", false
}

// Names returns the bots the filter selects.
func (f AIBotFilter) Names() []string {
	if f == AIBotAny {
		return AIBotNames(AIBotKinds())
	}
	return AIBotNames([]AIBotKind{AIBotKind(f)})
}

// AIBotCheck is what the address says about the claim of a bot. Stored as text in the database.
type AIBotCheck string

const (
	AIBotUnchecked AIBotCheck = ""          // no list to compare with
	AIBotConfirmed AIBotCheck = "confirmed" // on the list of the company
	AIBotNotListed AIBotCheck = "not_listed"
)

// AIBotHit identifies the requests of one IP by the bot it claims to be and the route it used.
type AIBotHit struct {
	Bot, Router string
	Refused     bool // by the options of the site
}

// AIBotVisit is how often one IP, claiming to be Bot, used one route on one UTC day.
type AIBotVisit struct {
	Day         time.Time
	IP          string
	Bot, Router string
	Requests    int
	Refused     int // how many of Requests got a 403 because of the options of the site
	LastSeen    time.Time
	Check       AIBotCheck
}

// AIBotClaim is a bot that one IP claimed to be.
type AIBotClaim struct {
	Bot   string
	Check AIBotCheck
}

// AIBotSummary is what everyone who claimed to be one bot did in a period.
type AIBotSummary struct {
	Bot             string
	IPs             int
	Requests        int
	Refused         int
	Confirmed       int // requests from addresses of the company
	NotListed       int // requests from other addresses
	LastSeen        time.Time
	RequestsByRoute []KeyCount // busiest first; an empty value is a request without a route
}

// AIBotRepository stores the visits of declared AI bots. IPDailyAccessRepository.PurgeBefore
// also deletes the old ones.
type AIBotRepository interface {
	AddAIBotVisits(visits []AIBotVisit) error
	// AIBotSummaries returns the bots seen between from and to (UTC days, inclusive), busiest first.
	AIBotSummaries(from, to time.Time) ([]AIBotSummary, error)
	// AIBotClaims returns the bots each of ips claimed to be in the period.
	AIBotClaims(from, to time.Time, ips []string) (map[string][]AIBotClaim, error)
}
