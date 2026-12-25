package netinfo

import (
	"testing"
	"time"
)

func TestHostMatcher(t *testing.T) {
	match := HostMatcher("http://127.0.0.1:8080", time.Second)
	if !match("127.0.0.1") || match("127.0.0.2") || match("") {
		t.Error("must match only the address of the URL host")
	}
	if HostMatcher("", time.Second)("127.0.0.1") {
		t.Error("an empty URL must match nothing")
	}
}
