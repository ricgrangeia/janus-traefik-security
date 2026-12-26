package logs

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func appendLog(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
}

func logLine(ip, path string) string {
	return fmt.Sprintf(`{"ClientAddr":"%s:1234","DownstreamStatus":403,"RequestPath":"%s","RequestMethod":"GET","ServiceName":"app@docker","StartUTC":"%s"}`,
		ip, path, time.Now().UTC().Format(time.RFC3339Nano)) + "\n"
}

func TestHugeURLDoesNotHideOtherRequests(t *testing.T) {
	for _, size := range []int{70_000, 1 << 20} {
		path := filepath.Join(t.TempDir(), "access.log")
		appendLog(t, path, "\n")
		analyzer := NewTrafficAnalyzer(path, time.Minute)
		tailer := NewAccessLogTailer(path, time.Minute)
		analyzer.poll()
		tailer.poll()

		appendLog(t, path, logLine("198.51.100.1", "/"+strings.Repeat("a", size))+
			strings.Repeat(logLine("198.51.100.2", "/.env"), 100))
		analyzer.poll()
		tailer.poll()

		totals := map[string]int{}
		for _, s := range analyzer.TopIPs(10) {
			totals[s.IP] = s.Total
		}
		if totals["198.51.100.1"] != 1 || totals["198.51.100.2"] != 100 {
			t.Errorf("URL of %d bytes: analyzer totals = %v, want 1 and 100", size, totals)
		}
		since := time.Now().Add(-time.Hour)
		if n := len(tailer.HitsForIP("198.51.100.2", since)); n != 100 {
			t.Errorf("URL of %d bytes: tailer saw %d of 100 requests", size, n)
		}
		hits := tailer.HitsForIP("198.51.100.1", since)
		if len(hits) != 1 || len(hits[0].Path) != maxPathLen {
			t.Errorf("URL of %d bytes: long path not kept and cut to %d", size, maxPathLen)
		}
	}
}

func TestHalfWrittenLineIsReadLater(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	appendLog(t, path, "\n")
	a := NewTrafficAnalyzer(path, time.Minute)
	a.poll()

	line := logLine("198.51.100.1", "/")
	appendLog(t, path, line+line[:40])
	a.poll()
	appendLog(t, path, line[40:])
	a.poll()
	if got := a.TopIPs(1); len(got) != 1 || got[0].Total != 2 {
		t.Errorf("stats = %+v, want 2 requests", got)
	}
}
