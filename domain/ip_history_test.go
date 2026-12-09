package domain

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestNormalizePath(t *testing.T) {
	cases := []struct{ in, want string }{
		{"/a?b=1", "/a"},
		{"/", "/"},
		{"?x", ""},
		{strings.Repeat("a", 300), strings.Repeat("a", MaxStoredPathLen)},
	}
	for _, c := range cases {
		if got := NormalizePath(c.in); got != c.want {
			t.Errorf("NormalizePath(%q) = %q, want %q", c.in, got, c.want)
		}
	}

	// "é" is 2 bytes and starts at byte 199, so a plain cut at 200 would split it.
	split := strings.Repeat("a", MaxStoredPathLen-1) + "é" + "bbb"
	got := NormalizePath(split)
	if !utf8.ValidString(got) || len(got) > MaxStoredPathLen {
		t.Errorf("NormalizePath(split) = %q (%d bytes), want valid UTF-8 of at most %d bytes", got, len(got), MaxStoredPathLen)
	}
}

func TestTruncateUserAgent(t *testing.T) {
	if got := TruncateUserAgent("curl/8.0"); got != "curl/8.0" {
		t.Errorf("short UA changed to %q", got)
	}
	if got := TruncateUserAgent(strings.Repeat("a", 300)); len(got) != MaxUserAgentLen {
		t.Errorf("long UA has %d bytes, want %d", len(got), MaxUserAgentLen)
	}
	split := strings.Repeat("a", MaxUserAgentLen-1) + "é" + "bbb"
	got := TruncateUserAgent(split)
	if !utf8.ValidString(got) || len(got) > MaxUserAgentLen {
		t.Errorf("TruncateUserAgent(split) = %q (%d bytes), want valid UTF-8 of at most %d bytes", got, len(got), MaxUserAgentLen)
	}
}

func TestParseIPAddress(t *testing.T) {
	valid := []struct{ in, want string }{
		{"1.2.3.4", "1.2.3.4"},
		{"2001:DB8::1", "2001:db8::1"},
		{"::ffff:1.2.3.4", "1.2.3.4"},
	}
	for _, c := range valid {
		got, ok := ParseIPAddress(c.in)
		if !ok || got != c.want {
			t.Errorf("ParseIPAddress(%q) = %q, %v; want %q, true", c.in, got, ok, c.want)
		}
	}
	for _, in := range []string{"fe80::1%eth0", "1.2.3", "abc", "", " 1.2.3.4", "1.2.3.4/24"} {
		if got, ok := ParseIPAddress(in); ok {
			t.Errorf("ParseIPAddress(%q) = %q, true; want rejected", in, got)
		}
	}
}

func TestAccessDetailKindMaxPerDay(t *testing.T) {
	cases := []struct {
		kind AccessDetailKind
		want int
	}{
		{AccessDetailPath, 32},
		{AccessDetailUserAgent, 8},
		{AccessDetailKind("x"), 0},
	}
	for _, c := range cases {
		if got := c.kind.MaxPerDay(); got != c.want {
			t.Errorf("%q.MaxPerDay() = %d, want %d", c.kind, got, c.want)
		}
	}
}
