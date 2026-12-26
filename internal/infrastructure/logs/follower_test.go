package logs

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestFollowerAcrossRotations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	rename := func() {
		if err := os.Rename(path, path+".1"); err != nil {
			t.Fatal(err)
		}
	}
	l := &follower{path: path}
	defer l.close()

	for _, step := range []struct {
		name string
		do   func()
		want []string
	}{
		{"existing entries are skipped", func() { appendLog(t, path, "old\n") }, nil},
		{"new line", func() { appendLog(t, path, "a\n") }, []string{"a"}},
		{"nothing new", func() {}, nil},
		{"renamed and recreated", func() {
			appendLog(t, path, "b\n")
			rename()
			appendLog(t, path, "c\n")
		}, []string{"b", "c"}},
		{"new file already longer than the old one", func() {
			rename()
			appendLog(t, path, "d\ne\nf\ng\n")
		}, []string{"d", "e", "f", "g"}},
		{"renamed but not recreated yet", func() {
			rename()
			appendLog(t, path+".1", "h\n")
		}, []string{"h"}},
		{"recreated later", func() {
			appendLog(t, path+".1", "i\n")
			appendLog(t, path, "j\n")
		}, []string{"i", "j"}},
		{"truncated in place", func() {
			if err := os.Truncate(path, 0); err != nil {
				t.Fatal(err)
			}
		}, nil},
		{"line after truncation", func() { appendLog(t, path, "k\n") }, []string{"k"}},
	} {
		step.do()
		var got []string
		if err := l.readNew(func(line []byte) { got = append(got, string(line)) }); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if !slices.Equal(got, step.want) {
			t.Errorf("%s: read %v, want %v", step.name, got, step.want)
		}
	}
}

func TestFollowerReadsFileCreatedAfterStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	l := &follower{path: path}
	defer l.close()
	lines := 0
	count := func([]byte) { lines++ }
	if err := l.readNew(count); !os.IsNotExist(err) {
		t.Fatalf("err = %v, want not exist", err)
	}
	appendLog(t, path, "a\nb\n")
	if err := l.readNew(count); err != nil || lines != 2 {
		t.Errorf("read %d lines (err %v), want 2", lines, err)
	}
}

func TestRotationLosesNoRequests(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	appendLog(t, path, "\n")
	analyzer, tailer := NewTrafficAnalyzer(path, time.Minute), NewAccessLogTailer(path, time.Minute)
	analyzer.poll()
	tailer.poll()

	const ip = "198.51.100.1"
	appendLog(t, path, logLine(ip, "/before"))
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	appendLog(t, path, logLine(ip, "/after"))
	analyzer.poll()
	tailer.poll()
	if s, _ := analyzer.StatsForIP(ip); s.Total != 2 {
		t.Errorf("analyzer counted %d requests, want 2", s.Total)
	}
	if n := len(tailer.HitsForIP(ip, time.Now().Add(-time.Hour))); n != 2 {
		t.Errorf("tailer counted %d requests, want 2", n)
	}
}
