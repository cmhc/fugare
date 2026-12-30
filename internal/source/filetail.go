package source

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"
)

// LongLineMode controls how FileTail handles a line longer than MaxLineBytes.
type LongLineMode int

const (
	// LongLineSplit emits an overlong line as consecutive chunks of at most
	// MaxLineBytes bytes. It is the zero value and the default.
	LongLineSplit LongLineMode = iota
	// LongLineDrop discards an overlong line entirely up to the next newline.
	LongLineDrop
)

const (
	fingerprintBytes = 256
	readChunkBytes   = 32 * 1024
)

// FileTail tails a single file by polling. It detects file rotation by file
// identity and truncation by offset (with a small prefix fingerprint), reopens
// the new file and emits complete lines to the callback.
//
// The zero value is not usable; Path must be set. Runtime filesystem errors are
// reported through OnError and retried on later polls.
type FileTail struct {
	Path string
	// PollInterval is how often the file is checked. Defaults to
	// DefaultPollInterval.
	PollInterval time.Duration
	// MaxLineBytes is the maximum number of bytes emitted per line before
	// LongLine takes effect. Defaults to DefaultMaxLineBytes.
	MaxLineBytes int
	// LongLine selects split or drop for lines longer than MaxLineBytes.
	LongLine LongLineMode
	// FromBeginning starts reading at offset 0 when the file already exists at
	// Start. By default a live tail starts at the current end of file. Files
	// that appear after Start are always read from the beginning.
	FromBeginning bool
	// Format selects the line envelope decoder: auto (default), raw,
	// docker-json or cri.
	Format string
	// OnError, when set, receives contextual runtime errors. It is never
	// called with nil. Errors do not stop the tail.
	OnError func(error)
}

var _ LogSource = (*FileTail)(nil)

type tailState struct {
	file         *os.File
	info         os.FileInfo
	offset       int64
	pending      []byte
	dropping     bool
	prefix       []byte
	everOpened   bool
	lastErr      string
	maxLineBytes int
	longLine     LongLineMode
	decoder      *LineDecoder
}

// Start polls the configured file until ctx is cancelled.
func (t *FileTail) Start(ctx context.Context, emit func(line string)) error {
	if ctx == nil {
		return errors.New("source: file tail context is nil")
	}
	if emit == nil {
		return errors.New("source: file tail emit callback is nil")
	}
	if strings.TrimSpace(t.Path) == "" {
		return errors.New("source: file tail path is required")
	}
	interval := t.PollInterval
	if interval <= 0 {
		interval = DefaultPollInterval
	}
	maxLine := t.MaxLineBytes
	if maxLine <= 0 {
		maxLine = DefaultMaxLineBytes
	}
	if t.LongLine != LongLineSplit && t.LongLine != LongLineDrop {
		return fmt.Errorf("source: file tail has invalid long line mode %d", t.LongLine)
	}
	decoder, err := NewLineDecoder(t.Format)
	if err != nil {
		return err
	}

	st := &tailState{maxLineBytes: maxLine, longLine: t.LongLine, decoder: decoder}
	defer st.close()

	if ctx.Err() != nil {
		return nil
	}
	t.poll(st, true, emit)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			t.poll(st, false, emit)
		}
	}
}

func (t *FileTail) poll(st *tailState, firstPoll bool, emit func(string)) {
	if st.file == nil {
		atStart := firstPoll && !st.everOpened
		if err := t.openFile(st, atStart); err != nil {
			t.reportError(st, fmt.Errorf("source: open %q: %w", t.Path, err))
			return
		}
		st.everOpened = true
		st.lastErr = ""
	}

	pathInfo, statErr := os.Stat(t.Path)
	switch {
	case statErr != nil:
		if !errors.Is(statErr, fs.ErrNotExist) {
			t.reportError(st, fmt.Errorf("source: stat %q: %w", t.Path, statErr))
		}
	case !os.SameFile(st.info, pathInfo):
		// Rotation: drain remaining data from the old handle, then reopen the
		// new file from offset 0.
		t.readAvailable(st, emit)
		st.close()
		if err := t.openFile(st, false); err != nil {
			t.reportError(st, fmt.Errorf("source: reopen rotated file %q: %w", t.Path, err))
			return
		}
		st.lastErr = ""
	default:
		if pathInfo.Size() < st.offset {
			st.resetForTruncate()
		} else if st.offset > 0 {
			match, err := st.prefixMatches(st.file)
			if err != nil {
				t.reportError(st, fmt.Errorf("source: verify %q prefix: %w", t.Path, err))
			} else if !match {
				st.resetForTruncate()
			}
		}
	}

	if st.file != nil {
		t.readAvailable(st, emit)
	}
}

func (t *FileTail) openFile(st *tailState, atStart bool) error {
	f, err := os.Open(t.Path)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	offset := int64(0)
	if atStart && !t.FromBeginning {
		offset = info.Size()
	}
	st.file = f
	st.info = info
	st.offset = offset
	st.pending = st.pending[:0]
	st.dropping = false
	st.prefix = st.prefix[:0]
	if st.decoder != nil {
		st.decoder.Reset()
	}
	st.updatePrefix(f)
	return nil
}

func (st *tailState) close() {
	if st.file != nil {
		_ = st.file.Close()
	}
	st.file = nil
	st.info = nil
	st.offset = 0
	st.prefix = st.prefix[:0]
}

func (st *tailState) resetForTruncate() {
	st.offset = 0
	st.pending = st.pending[:0]
	st.dropping = false
	st.prefix = st.prefix[:0]
	if st.decoder != nil {
		st.decoder.Reset()
	}
}

func (t *FileTail) readAvailable(st *tailState, emit func(string)) {
	if st.file == nil {
		return
	}
	buf := make([]byte, readChunkBytes)
	for {
		n, err := st.file.ReadAt(buf, st.offset)
		if n > 0 {
			st.offset += int64(n)
			st.feed(buf[:n], emit)
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				t.reportError(st, fmt.Errorf("source: read %q at offset %d: %w", t.Path, st.offset, err))
			}
			break
		}
		if n == 0 {
			break
		}
	}
	st.updatePrefix(st.file)
}

func (st *tailState) feed(data []byte, emit func(string)) {
	maxLine := st.maxLineBytes
	for _, b := range data {
		if b == '\n' {
			if st.dropping {
				st.dropping = false
				st.pending = st.pending[:0]
				continue
			}
			if len(st.pending) > 0 {
				line := strings.TrimSuffix(string(st.pending), "\r")
				st.pending = st.pending[:0]
				if line != "" {
					st.emitLine(line, emit)
				}
			}
			continue
		}
		if st.dropping {
			continue
		}
		if st.longLine == LongLineDrop {
			if len(st.pending) >= maxLine {
				st.pending = st.pending[:0]
				st.dropping = true
				continue
			}
			st.pending = append(st.pending, b)
			continue
		}
		st.pending = append(st.pending, b)
		if len(st.pending) >= maxLine {
			line := strings.TrimSuffix(string(st.pending), "\r")
			st.pending = st.pending[:0]
			if line != "" {
				st.emitLine(line, emit)
			}
		}
	}
}

func (st *tailState) emitLine(line string, emit func(string)) {
	if st.decoder == nil {
		emit(line)
		return
	}
	for _, out := range st.decoder.Decode(line) {
		if out != "" {
			emit(out)
		}
	}
}

func (st *tailState) updatePrefix(f *os.File) {
	want := int(st.offset)
	if want > fingerprintBytes {
		want = fingerprintBytes
	}
	if len(st.prefix) >= want {
		return
	}
	buf := make([]byte, want-len(st.prefix))
	n, _ := f.ReadAt(buf, int64(len(st.prefix)))
	if n > 0 {
		st.prefix = append(st.prefix, buf[:n]...)
	}
}

func (st *tailState) prefixMatches(f *os.File) (bool, error) {
	if len(st.prefix) == 0 {
		return true, nil
	}
	buf := make([]byte, len(st.prefix))
	n, err := f.ReadAt(buf, 0)
	if n < len(buf) {
		if err == nil || errors.Is(err, io.EOF) {
			return false, nil
		}
		return false, err
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	return bytes.Equal(buf, st.prefix), nil
}

func (t *FileTail) reportError(st *tailState, err error) {
	if err == nil {
		return
	}
	msg := err.Error()
	if msg == st.lastErr {
		return
	}
	st.lastErr = msg
	if t.OnError != nil {
		t.OnError(err)
	}
}
