package netinfo

import (
	"net"
	"net/http"
	"strings"
)

// PeerIP returns the address that opened the connection.
func PeerIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// LastForwardedFor returns the last X-Forwarded-For entry, the one the nearest proxy added, or
// "" when it is not an address. Only trust it when PeerIP is a known proxy.
func LastForwardedFor(r *http.Request) string {
	xff := r.Header.Values("X-Forwarded-For")
	if len(xff) == 0 {
		return ""
	}
	last := xff[len(xff)-1]
	last = strings.TrimSpace(last[strings.LastIndex(last, ",")+1:])
	if net.ParseIP(last) == nil {
		return ""
	}
	return last
}
