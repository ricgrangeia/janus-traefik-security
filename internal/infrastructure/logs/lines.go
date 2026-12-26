package logs

import (
	"bufio"
	"bytes"
	"io"
	"strings"
)

// Longest request values kept in memory. Clients choose them, and Traefik accepts up to
// 1 MB of headers by default.
const (
	maxPathLen   = 2048
	maxMethodLen = 32
)

// readLines calls fn for each complete line of r, whatever its length, and returns the
// bytes consumed. A last line still being written is left for the next read. The slice
// given to fn has no line ending.
func readLines(r io.Reader, fn func(line []byte)) (int64, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	var consumed int64
	for {
		line, err := br.ReadBytes('\n')
		if err == io.EOF {
			return consumed, nil
		}
		if err != nil {
			return consumed, err
		}
		consumed += int64(len(line))
		if line = bytes.TrimRight(line, "\r\n"); len(line) > 0 {
			fn(line)
		}
	}
}

// clip cuts s to at most n bytes. The result is a copy, so the original can be freed.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.Clone(strings.ToValidUTF8(s[:n], ""))
}
