package domain

import (
	"slices"
	"testing"
)

func TestDetectAIBot(t *testing.T) {
	cases := map[string]string{
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.4; +https://openai.com/gptbot":                                                                              "GPTBot",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36; compatible; OAI-SearchBot/1.4; +https://openai.com/searchbot": "OAI-SearchBot",
		"Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)":                                                                                                                   "ClaudeBot",
		"Claude-User (claude-code/2.1.0; +https://support.anthropic.com/)":                                                                                                                    "claude-code",
		"Mozilla/5.0 (compatible; Claude-User/1.0; +Claude-User@anthropic.com)":                                                                                                               "Claude-User",
		"meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)":                                                                                           "meta-externalagent",
		"gptbot": "GPTBot",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36": "",
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)":                                        "",
		"NotGPTBot/1.0":    "",
		"GPTBot-Killer/1":  "",
		"NotGPTBot GPTBot": "GPTBot",
		"":                 "",
	}
	for ua, want := range cases {
		b, ok := DetectAIBot(ua)
		if b.Name != want || ok != (want != "") {
			t.Errorf("DetectAIBot(%q) = %q, want %q", ua, b.Name, want)
		}
	}
}

func TestEveryAIBotIsFoundByItsOwnName(t *testing.T) {
	for _, b := range aiBots {
		if got, _ := DetectAIBot("Mozilla/5.0 (compatible; " + b.Name + "/1.0)"); got.Name != b.Name {
			t.Errorf("%s was taken for %q", b.Name, got.Name)
		}
	}
}

func TestAIBotFilter(t *testing.T) {
	if _, ok := ParseAIBotFilter("GPTBot"); ok {
		t.Error("a bot name is not a filter")
	}
	f, ok := ParseAIBotFilter("training")
	if !ok || !slices.Contains(f.Names(), "GPTBot") || slices.Contains(f.Names(), "ChatGPT-User") {
		t.Errorf("training = %v", f.Names())
	}
	if len(AIBotAny.Names()) != len(aiBots) {
		t.Error("any must select every bot")
	}
}
