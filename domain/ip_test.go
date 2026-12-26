package domain

import "testing"

func TestNormalizeIP(t *testing.T) {
	for in, want := range map[string]string{
		" 1.2.3.4 ":            "1.2.3.4",
		"2001:DB8::1":          "2001:db8::1",
		"2001:db8:0:0:0:0:0:1": "2001:db8::1",
		"::ffff:1.2.3.4":       "1.2.3.4",
		"fe80::1%eth0":         "fe80::1",
		"not-an-ip":            "not-an-ip",
	} {
		if got := NormalizeIP(in); got != want {
			t.Errorf("NormalizeIP(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIsInternalIP(t *testing.T) {
	for ip, want := range map[string]bool{
		"172.18.0.1": true, "10.0.0.1": true, "192.168.1.1": true, "127.0.0.1": true, "::1": true,
		"100.100.1.1": true, "fd00::1": true, "fe80::1": true, "::ffff:10.0.0.1": true,
		"8.8.8.8": false, "172.32.0.1": false, "2001:4860:4860::8888": false, "not-an-ip": false,
	} {
		if got := IsInternalIP(ip); got != want {
			t.Errorf("IsInternalIP(%q) = %v, want %v", ip, got, want)
		}
	}
}
