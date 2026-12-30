package source

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"
)

// DefaultJournaldMaxLineBytes bounds one journalctl JSON output line.
const DefaultJournaldMaxLineBytes = 1 << 20

const journaldHealthyRun = 30 * time.Second

type Process interface {
	Stdout() io.Reader
	Wait() error
}

// Runner starts a child process. ExecRunner is used by default; tests can
// inject a fake implementation.
type Runner interface {
	Start(ctx context.Context, argv []string) (Process, error)
}

// ExecRunner starts real OS subprocesses.
type ExecRunner struct{}

type execProcess struct {
	cmd    *exec.Cmd
	stdout io.ReadCloser
	stderr *limitedBuffer
}

// Start launches argv[0] with argv[1:] under ctx and returns its stdout process
// handle.
func (ExecRunner) Start(ctx context.Context, argv []string) (Process, error) {
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return nil, errors.New("source: journald command is empty")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("source: journald stdout pipe: %w", err)
	}
	stderr := &limitedBuffer{limit: 4096}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("source: start %s: %w", argv[0], err)
	}
	return &execProcess{cmd: cmd, stdout: stdout, stderr: stderr}, nil
}

func (p *execProcess) Stdout() io.Reader { return p.stdout }

func (p *execProcess) Wait() error {
	err := p.cmd.Wait()
	if err == nil {
		return nil
	}
	if msg := strings.TrimSpace(p.stderr.String()); msg != "" {
		return fmt.Errorf("%w: %s", err, msg)
	}
	return err
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	total := len(p)
	if b.buf.Len() < b.limit {
		n := b.limit - b.buf.Len()
		if n > len(p) {
			n = len(p)
		}
		_, _ = b.buf.Write(p[:n])
	}
	return total, nil
}

func (b *limitedBuffer) String() string { return b.buf.String() }

// DefaultJournaldCommand returns the argv used to follow one systemd unit in
// JSON mode.
func DefaultJournaldCommand(unit string) []string {
	return []string{"journalctl", "-f", "-o", "json", "-u", unit, "--no-pager"}
}

// JournaldSource follows one systemd unit by running journalctl and restarts
// the subprocess with exponential backoff whenever it exits unexpectedly.
type JournaldSource struct {
	// Unit is the systemd unit passed to journalctl when Command is nil.
	Unit string
	// Command overrides the journalctl argv when non-nil.
	Command func() []string
	// Runner starts the journalctl subprocess. Defaults to ExecRunner.
	Runner Runner
	// InitialBackoff is the first restart delay. Defaults to
	// DefaultRestartBackoff.
	InitialBackoff time.Duration
	// MaxBackoff caps the restart delay. Defaults to
	// DefaultMaxRestartBackoff.
	MaxBackoff time.Duration
	// MaxLineBytes bounds one JSON output line. Defaults to
	// DefaultJournaldMaxLineBytes; oversized lines are skipped.
	MaxLineBytes int
	// OnError, when set, receives contextual runtime errors. It never receives
	// nil and never stops the source.
	OnError func(error)
}

var _ LogSource = (*JournaldSource)(nil)

// Start runs journalctl until ctx is cancelled, emitting each entry's MESSAGE
// field as one log line.
func (j *JournaldSource) Start(ctx context.Context, emit func(line string)) error {
	if ctx == nil {
		return errors.New("source: journald context is nil")
	}
	if emit == nil {
		return errors.New("source: journald emit callback is nil")
	}
	command := j.Command
	if command == nil {
		unit := strings.TrimSpace(j.Unit)
		if unit == "" {
			return errors.New("source: journald unit is required")
		}
		command = func() []string { return DefaultJournaldCommand(unit) }
	}
	runner := j.Runner
	if runner == nil {
		runner = ExecRunner{}
	}
	initialBackoff := j.InitialBackoff
	if initialBackoff <= 0 {
		initialBackoff = DefaultRestartBackoff
	}
	maxBackoff := j.MaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = DefaultMaxRestartBackoff
	}
	if maxBackoff < initialBackoff {
		maxBackoff = initialBackoff
	}
	maxLine := j.MaxLineBytes
	if maxLine <= 0 {
		maxLine = DefaultJournaldMaxLineBytes
	}

	backoff := initialBackoff
	for {
		if ctx.Err() != nil {
			return nil
		}
		argv := command()
		startedAt := time.Now()
		proc, err := runner.Start(ctx, argv)
		if err == nil && proc == nil {
			err = errors.New("runner returned nil process")
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			j.reportError(fmt.Errorf("source: start journald: %w", err))
		} else {
			runErr := j.consume(proc, maxLine, emit)
			waitErr := proc.Wait()
			if ctx.Err() != nil {
				return nil
			}
			if runErr != nil {
				j.reportError(fmt.Errorf("source: read journald output: %w", runErr))
			}
			if waitErr != nil {
				j.reportError(fmt.Errorf("source: journald exited: %w", waitErr))
			} else {
				j.reportError(errors.New("source: journald exited unexpectedly"))
			}
			if time.Since(startedAt) >= journaldHealthyRun {
				backoff = initialBackoff
			}
		}
		if !sleepContext(ctx, backoff) {
			return nil
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func (j *JournaldSource) consume(proc Process, maxLine int, emit func(string)) error {
	stdout := proc.Stdout()
	if stdout == nil {
		return errors.New("journald process returned nil stdout")
	}
	return forEachLine(stdout, maxLine, func(line []byte) error {
		j.handleJournalLine(line, emit)
		return nil
	})
}

type journaldEntry struct {
	Message json.RawMessage `json:"MESSAGE"`
}

func (j *JournaldSource) handleJournalLine(line []byte, emit func(string)) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return
	}
	var entry journaldEntry
	if err := json.Unmarshal(line, &entry); err != nil {
		j.reportError(fmt.Errorf("source: parse journald JSON line %q: %w", truncateSnippet(line), err))
		return
	}
	if len(entry.Message) == 0 {
		return
	}
	msg, err := decodeJournaldMessage(entry.Message)
	if err != nil {
		j.reportError(fmt.Errorf("source: decode journald MESSAGE %s: %w", truncateSnippet(entry.Message), err))
		return
	}
	msg = strings.TrimRight(msg, "\r\n")
	if msg == "" {
		return
	}
	emit(msg)
}

func decodeJournaldMessage(raw json.RawMessage) (string, error) {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s, nil
	}
	var nums []int
	if err := json.Unmarshal(raw, &nums); err != nil {
		return "", errors.New("MESSAGE is neither a string nor a byte array")
	}
	b := make([]byte, 0, len(nums))
	for _, n := range nums {
		if n < 0 || n > 255 {
			return "", fmt.Errorf("MESSAGE byte array value %d out of range", n)
		}
		b = append(b, byte(n))
	}
	return string(b), nil
}

func (j *JournaldSource) reportError(err error) {
	if err != nil && j.OnError != nil {
		j.OnError(err)
	}
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		select {
		case <-ctx.Done():
			return false
		default:
			return true
		}
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func truncateSnippet(b []byte) string {
	const max = 120
	if len(b) > max {
		return string(b[:max]) + "..."
	}
	return string(b)
}

// forEachLine reads newline-delimited records from r, bounding each record to
// maxBytes. Records longer than maxBytes are skipped. Empty records are not
// passed to fn.
func forEachLine(r io.Reader, maxBytes int, fn func([]byte) error) error {
	br := bufio.NewReaderSize(r, 32*1024)
	line := make([]byte, 0, 512)
	dropping := false
	for {
		frag, err := br.ReadSlice('\n')
		hasNL := len(frag) > 0 && frag[len(frag)-1] == '\n'
		content := frag
		if hasNL {
			content = frag[:len(frag)-1]
		}
		if len(content) > 0 && !dropping {
			if len(line)+len(content) > maxBytes {
				dropping = true
				line = line[:0]
			} else {
				line = append(line, content...)
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if hasNL || err != nil || dropping {
			if dropping {
				dropping = false
				line = line[:0]
			} else if len(line) > 0 {
				if ferr := fn(line); ferr != nil {
					return ferr
				}
				line = line[:0]
			}
		}
		if err != nil {
			return nil
		}
	}
}
