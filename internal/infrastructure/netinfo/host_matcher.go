package netinfo

import (
	"context"
	"log/slog"
	"net"
	"net/url"
	"time"
)

// HostMatcher returns a function that reports whether an IP belongs to the host of rawURL.
// The name is resolved on every call because a container gets a new IP when recreated.
func HostMatcher(rawURL string, timeout time.Duration) func(ip string) bool {
	host := ""
	if u, err := url.Parse(rawURL); err == nil {
		host = u.Hostname()
	}
	return func(ip string) bool {
		want := net.ParseIP(ip)
		if host == "" || want == nil {
			return false
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupHost(ctx, host)
		if err != nil {
			slog.Warn("could not resolve proxy host", "host", host, "err", err)
			return false
		}
		for _, a := range addrs {
			if want.Equal(net.ParseIP(a)) {
				return true
			}
		}
		return false
	}
}
