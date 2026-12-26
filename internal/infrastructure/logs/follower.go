package logs

import (
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
)

// follower reads what is appended to a log file, across rotations. It keeps the file open
// between reads: after a rename the end of the old file is still reachable through it.
// Not safe for concurrent use.
type follower struct {
	path    string
	file    *os.File
	offset  int64
	started bool // a file that appears after the first read is new and is read whole
}

// readNew calls fn for each line added since the last call. The first call skips what the
// file already holds, which can be hundreds of MB.
func (l *follower) readNew(fn func(line []byte)) error {
	current, err := os.Open(l.path)
	if errors.Is(err, fs.ErrNotExist) {
		l.started = true
	}
	if l.file == nil {
		if err != nil {
			return err
		}
		l.file, l.offset = current, 0
		if !l.started {
			l.started = true
			if l.offset, err = current.Seek(0, io.SeekEnd); err != nil {
				return err
			}
			slog.Info("access log: skipping existing entries", "path", l.path, "size_bytes", l.offset)
		}
		return l.drain(fn)
	}

	replaced := err == nil && !sameFile(l.file, current)
	if current != nil && !replaced {
		_ = current.Close()
	}
	// The path was opened before this read, so a file already replaced gets no more lines.
	drainErr := l.drain(fn)
	if !replaced {
		return drainErr
	}
	slog.Info("access log: rotation detected", "path", l.path)
	_ = l.file.Close()
	l.file, l.offset = current, 0
	return errors.Join(drainErr, l.drain(fn))
}

func (l *follower) drain(fn func(line []byte)) error {
	info, err := l.file.Stat()
	if err != nil {
		return err
	}
	if info.Size() < l.offset { // emptied in place (logrotate copytruncate)
		slog.Info("access log: file truncated", "path", l.path)
		l.offset = 0
	}
	if _, err := l.file.Seek(l.offset, io.SeekStart); err != nil {
		return err
	}
	consumed, err := readLines(l.file, fn)
	l.offset += consumed
	return err
}

func (l *follower) close() {
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
}

func sameFile(a, b *os.File) bool {
	ia, errA := a.Stat()
	ib, errB := b.Stat()
	return errA == nil && errB == nil && os.SameFile(ia, ib)
}
