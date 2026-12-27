package domain

import "testing"

func TestIsCloudflareIP(t *testing.T) {
	for ip, want := range map[string]bool{
		"104.16.1.1": true, "172.71.0.9": true, "::ffff:162.158.1.1": true, "2606:4700::1": true,
		"172.80.0.1": false, "8.8.8.8": false, "2001:db8::1": false, "": false, "nonsense": false,
	} {
		if got := IsCloudflareIP(ip); got != want {
			t.Errorf("IsCloudflareIP(%q) = %v", ip, got)
		}
	}
}
