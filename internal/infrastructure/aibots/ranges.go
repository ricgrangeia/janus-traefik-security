// Package aibots checks the address of a bot against the list its company publishes.
package aibots

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/janus-project/janus/domain"
)

const (
	fetchTimeout = 10 * time.Second
	refreshAfter = 24 * time.Hour
	retryAfter   = time.Hour
	maxListSize  = 2 << 20
)

// Ranges keeps the published lists in memory. Each is fetched when a bot of that company is
// first seen, and again once a day. Not safe for concurrent use.
type Ranges struct {
	client *http.Client
	now    func() time.Time
	lists  map[string]*list
}

type list struct {
	prefixes []netip.Prefix // nil until the first successful fetch
	next     time.Time      // when to fetch again
}

// NewRanges returns an empty cache.
func NewRanges() *Ranges {
	return &Ranges{client: &http.Client{Timeout: fetchTimeout}, now: time.Now, lists: map[string]*list{}}
}

// Check compares ip with the list of bot. When the company has none, it cannot be read, or
// the visitor is hidden behind Cloudflare or a private network, there is no answer.
func (r *Ranges) Check(ctx context.Context, bot domain.AIBot, ip string) domain.AIBotCheck {
	addr, err := netip.ParseAddr(domain.NormalizeIP(ip))
	if err != nil || bot.RangesURL == "" || domain.IsCloudflareIP(ip) || domain.IsInternalIP(ip) {
		return domain.AIBotUnchecked
	}
	prefixes := r.prefixes(ctx, bot.RangesURL)
	switch {
	case len(prefixes) == 0:
		return domain.AIBotUnchecked
	case slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(addr) }):
		return domain.AIBotConfirmed
	}
	return domain.AIBotNotListed
}

func (r *Ranges) prefixes(ctx context.Context, url string) []netip.Prefix {
	l := r.lists[url]
	if l == nil {
		l = &list{}
		r.lists[url] = l
	}
	now := r.now()
	if now.Before(l.next) {
		return l.prefixes
	}
	prefixes, err := r.fetch(ctx, url)
	if err != nil {
		slog.Warn("could not read the addresses of a declared AI bot", "url", url, "err", err)
		l.next = now.Add(retryAfter)
		return l.prefixes // the last list read, if any
	}
	l.prefixes, l.next = prefixes, now.Add(refreshAfter)
	return prefixes
}

func (r *Ranges) fetch(ctx context.Context, url string) ([]netip.Prefix, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return parse(io.LimitReader(resp.Body, maxListSize))
}

// parse reads the format all the companies use. Some write an address without a mask. An entry
// it does not understand fails the whole list, or a genuine bot could look false.
func parse(body io.Reader) ([]netip.Prefix, error) {
	var doc struct {
		Prefixes []struct {
			V4 string `json:"ipv4Prefix"`
			V6 string `json:"ipv6Prefix"`
		} `json:"prefixes"`
	}
	if err := json.NewDecoder(body).Decode(&doc); err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, p := range doc.Prefixes {
		for _, s := range []string{p.V4, p.V6} {
			if s == "" {
				continue
			}
			prefix, err := netip.ParsePrefix(s)
			if err != nil {
				addr, addrErr := netip.ParseAddr(s)
				if addrErr != nil {
					return nil, err
				}
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			}
			out = append(out, prefix)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("the list is empty")
	}
	return out, nil
}
