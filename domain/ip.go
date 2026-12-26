package domain

import (
	"net/netip"
	"strings"
)

// sharedRange is the carrier-grade NAT range, also used by VPNs such as Tailscale.
var sharedRange = netip.MustParsePrefix("100.64.0.0/10")

// NormalizeIP returns the one spelling used to store and compare an address, since IPv6
// allows several. Text that is not an IP is returned trimmed.
func NormalizeIP(ip string) string {
	ip = strings.TrimSpace(ip)
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	return addr.Unmap().WithZone("").String()
}

// IsInternalIP reports whether ip belongs to a private, local or shared network. Behind
// Docker's gateway or a VPN one such address can stand for every visitor.
func IsInternalIP(ip string) bool {
	addr, err := netip.ParseAddr(NormalizeIP(ip))
	if err != nil {
		return false
	}
	return addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() || sharedRange.Contains(addr)
}
