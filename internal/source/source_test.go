package source

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func startTestSource(t *testing.T, src LogSource) <-chan string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	lines := make(chan string, 1024)
	done := make(chan error, 1)
	go func() {
		done <- src.Start(ctx, func(line string) {
			select {
			case lines <- line:
			case <-ctx.Done():
			}
		})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Start returned error after cancellation: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("Start did not return after context cancellation")
		}
	})
	return lines
}

func waitLine(t *testing.T, lines <-chan string, want string) {
	t.Helper()
	select {
	case got := <-lines:
		if got != want {
			t.Fatalf("emitted line = %q, want %q", got, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for line %q", want)
	}
}

func expectNoLine(t *testing.T, lines <-chan string, d time.Duration) {
	t.Helper()
	select {
	case got := <-lines:
		t.Fatalf("unexpected line emitted: %q", got)
	case <-time.After(d):
	}
}

type errorRecorder struct {
	mu   sync.Mutex
	errs []error
	ch   chan error
}

func newErrorRecorder() *errorRecorder {
	return &errorRecorder{ch: make(chan error, 128)}
}

func (r *errorRecorder) record(err error) {
	if err == nil {
		return
	}
	r.mu.Lock()
	r.errs = append(r.errs, err)
	r.mu.Unlock()
	select {
	case r.ch <- err:
	default:
	}
}

func (r *errorRecorder) messages() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.errs))
	for i, err := range r.errs {
		out[i] = err.Error()
	}
	return out
}

func waitErrorContaining(t *testing.T, rec *errorRecorder, want string) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	if strings.Contains(strings.Join(rec.messages(), "\n"), want) {
		return
	}
	for {
		select {
		case <-rec.ch:
			if strings.Contains(strings.Join(rec.messages(), "\n"), want) {
				return
			}
		case <-deadline:
			t.Fatalf("timed out waiting for error containing %q; got %v", want, rec.messages())
		}
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func appendFile(t *testing.T, path, content string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open %s for append: %v", path, err)
	}
	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		t.Fatalf("append %s: %v", path, err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close %s: %v", path, err)
	}
}

func TestFileTailConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.log")
	writeFile(t, path, "x\n")

	var emit = func(string) {}
	if err := (&FileTail{Path: path}).Start(nil, emit); err == nil {
		t.Error("nil context should fail")
	}
	if err := (&FileTail{Path: path}).Start(context.Background(), nil); err == nil {
		t.Error("nil emit should fail")
	}
	if err := (&FileTail{}).Start(context.Background(), emit); err == nil {
		t.Error("empty path should fail")
	}
	if err := (&FileTail{Path: path, LongLine: LongLineMode(9)}).Start(context.Background(), emit); err == nil {
		t.Error("invalid long line mode should fail")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := (&FileTail{Path: path}).Start(ctx, emit); err != nil {
		t.Errorf("already cancelled context should return nil, got %v", err)
	}
}

func TestFileTailAppend(t *testing.T) {
	t.Run("starts at end and emits appended lines", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "app.log")
		writeFile(t, path, "preexisting\n")

		lines := startTestSource(t, &FileTail{Path: path, PollInterval: 5 * time.Millisecond})
		time.Sleep(100 * time.Millisecond)
		expectNoLine(t, lines, 30*time.Millisecond)

		appendFile(t, path, "first\nsecond\n")
		waitLine(t, lines, "first")
		waitLine(t, lines, "second")

		// A partial line is buffered until its newline arrives.
		appendFile(t, path, "third")
		expectNoLine(t, lines, 50*time.Millisecond)
		appendFile(t, path, " line\ncrlf\r\n")
		waitLine(t, lines, "third line")
		waitLine(t, lines, "crlf")
	})

	t.Run("reads existing content from beginning", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "app.log")
		writeFile(t, path, "existing\n")

		lines := startTestSource(t, &FileTail{
			Path:          path,
			PollInterval:  5 * time.Millisecond,
			FromBeginning: true,
		})
		waitLine(t, lines, "existing")
		appendFile(t, path, "added\n")
		waitLine(t, lines, "added")
	})

	t.Run("waits for file creation", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "later.log")
		rec := newErrorRecorder()
		lines := startTestSource(t, &FileTail{
			Path:         path,
			PollInterval: 5 * time.Millisecond,
			OnError:      rec.record,
		})
		waitErrorContaining(t, rec, "source: open")
		if msgs := strings.Join(rec.messages(), "\n"); !strings.Contains(msgs, path) {
			t.Errorf("open error missing path context: %v", rec.messages())
		}

		writeFile(t, path, "created\n")
		waitLine(t, lines, "created")
	})

	t.Run("returns nil on cancellation", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "app.log")
		writeFile(t, path, "x\n")
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- (&FileTail{Path: path, PollInterval: 5 * time.Millisecond}).Start(ctx, func(string) {})
		}()
		time.Sleep(20 * time.Millisecond)
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Start after cancel returned %v, want nil", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("Start did not stop after cancellation")
		}
	})
}

func TestFileTailLongLines(t *testing.T) {
	t.Run("split", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "split.log")
		writeFile(t, path, "0123456789ABCDEF\n12345678\nabcdefghij\n")

		lines := startTestSource(t, &FileTail{
			Path:          path,
			PollInterval:  5 * time.Millisecond,
			MaxLineBytes:  8,
			LongLine:      LongLineSplit,
			FromBeginning: true,
		})
		for _, want := range []string{"01234567", "89ABCDEF", "12345678", "abcdefgh", "ij"} {
			waitLine(t, lines, want)
		}

		// A split line may span multiple polls.
		appendFile(t, path, "abcd")
		expectNoLine(t, lines, 50*time.Millisecond)
		appendFile(t, path, "efghij\n")
		waitLine(t, lines, "abcdefgh")
		waitLine(t, lines, "ij")
	})

	t.Run("drop", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "drop.log")
		writeFile(t, path, "0123456789ABCDEF\n12345678\nshort\n")

		lines := startTestSource(t, &FileTail{
			Path:          path,
			PollInterval:  5 * time.Millisecond,
			MaxLineBytes:  8,
			LongLine:      LongLineDrop,
			FromBeginning: true,
		})
		waitLine(t, lines, "12345678")
		waitLine(t, lines, "short")

		// Overlong line split across polls is still dropped as a whole.
		appendFile(t, path, "overlong-partial")
		expectNoLine(t, lines, 30*time.Millisecond)
		appendFile(t, path, "-tail\nnext\n")
		waitLine(t, lines, "next")
	})
}

func TestRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.log")
	writeFile(t, path, "old-1\n")

	lines := startTestSource(t, &FileTail{
		Path:          path,
		PollInterval:  5 * time.Millisecond,
		FromBeginning: true,
	})
	waitLine(t, lines, "old-1")
	appendFile(t, path, "old-2\n")
	waitLine(t, lines, "old-2")

	// Write one more line and rotate before the next poll: the old handle must
	// be drained before switching to the new file.
	appendFile(t, path, "old-3\n")
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatalf("rename rotated file: %v", err)
	}
	writeFile(t, path, "new-1\n")

	waitLine(t, lines, "old-3")
	waitLine(t, lines, "new-1")

	appendFile(t, path, "new-2\n")
	waitLine(t, lines, "new-2")
}

func TestTruncate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.log")
	writeFile(t, path, "alpha\nbeta\n")

	lines := startTestSource(t, &FileTail{
		Path:          path,
		PollInterval:  5 * time.Millisecond,
		FromBeginning: true,
	})
	waitLine(t, lines, "alpha")
	waitLine(t, lines, "beta")

	// Truncate and rewrite with content shorter than the previous offset.
	writeFile(t, path, "gamma\n")
	waitLine(t, lines, "gamma")
	appendFile(t, path, "delta\n")
	waitLine(t, lines, "delta")

	// Truncate and rewrite with content longer than the previous offset: the
	// prefix fingerprint detects the truncation and resets the offset.
	writeFile(t, path, "truncated-again-longer-line\n")
	waitLine(t, lines, "truncated-again-longer-line")

	appendFile(t, path, "tail\n")
	waitLine(t, lines, "tail")
}

// fakeProcess is an in-memory Process used by journald tests.
type fakeProcess struct {
	stdout io.Reader
	wait   func() error
}

func (p *fakeProcess) Stdout() io.Reader { return p.stdout }
func (p *fakeProcess) Wait() error {
	if p.wait == nil {
		return nil
	}
	return p.wait()
}

func exitingProcess(lines []string, waitErr error) Process {
	var b strings.Builder
	for _, line := range lines {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return &fakeProcess{
		stdout: strings.NewReader(b.String()),
		wait:   func() error { return waitErr },
	}
}

func streamingProcess(ctx context.Context, lines []string) Process {
	pr, pw := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for _, line := range lines {
			if _, err := io.WriteString(pw, line+"\n"); err != nil {
				break
			}
		}
		<-ctx.Done()
		_ = pw.Close()
	}()
	return &fakeProcess{
		stdout: pr,
		wait: func() error {
			<-done
			return nil
		},
	}
}

type fakeRunner struct {
	mu    sync.Mutex
	calls [][]string
	steps []func(context.Context) (Process, error)
	idx   int
}

func (f *fakeRunner) Start(ctx context.Context, argv []string) (Process, error) {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string(nil), argv...))
	if len(f.steps) == 0 {
		f.mu.Unlock()
		return nil, errors.New("fake runner has no steps")
	}
	step := f.steps[len(f.steps)-1]
	if f.idx < len(f.steps) {
		step = f.steps[f.idx]
	}
	f.idx++
	f.mu.Unlock()
	return step(ctx)
}

func (f *fakeRunner) Calls() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([][]string, len(f.calls))
	for i, call := range f.calls {
		out[i] = append([]string(nil), call...)
	}
	return out
}

func TestJournaldConfig(t *testing.T) {
	var emit = func(string) {}
	if err := (&JournaldSource{Unit: "sshd"}).Start(nil, emit); err == nil {
		t.Error("nil context should fail")
	}
	if err := (&JournaldSource{Unit: "sshd"}).Start(context.Background(), nil); err == nil {
		t.Error("nil emit should fail")
	}
	if err := (&JournaldSource{}).Start(context.Background(), emit); err == nil {
		t.Error("empty unit without Command should fail")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := (&JournaldSource{Unit: "sshd"}).Start(ctx, emit); err != nil {
		t.Errorf("already cancelled context should return nil, got %v", err)
	}
}

func TestJournaldParsesMessage(t *testing.T) {
	runner := &fakeRunner{
		steps: []func(context.Context) (Process, error){
			func(ctx context.Context) (Process, error) {
				long := `{"MESSAGE":"` + strings.Repeat("x", 200) + `"}`
				return streamingProcess(ctx, []string{
					`{"MESSAGE":"Failed password for root from 203.0.113.9","SYSLOG_IDENTIFIER":"sshd"}`,
					`not json`,
					long,
					`{"MESSAGE":"second line"}`,
					`{}`,
					`{"MESSAGE":[72,105]}`,
				}), nil
			},
		},
	}
	rec := newErrorRecorder()
	lines := startTestSource(t, &JournaldSource{
		Unit:         "sshd",
		Runner:       runner,
		MaxLineBytes: 128,
		OnError:      rec.record,
	})

	waitLine(t, lines, "Failed password for root from 203.0.113.9")
	waitErrorContaining(t, rec, "parse journald JSON line")
	waitLine(t, lines, "second line")
	waitLine(t, lines, "Hi")

	calls := runner.Calls()
	if len(calls) == 0 {
		t.Fatal("runner was never called")
	}
	want := []string{"journalctl", "-f", "-o", "json", "-u", "sshd", "--no-pager"}
	if got := calls[0]; strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("journalctl argv = %v, want %v", got, want)
	}
	if got := DefaultJournaldCommand("nginx"); strings.Join(got, "\x00") != strings.Join([]string{"journalctl", "-f", "-o", "json", "-u", "nginx", "--no-pager"}, "\x00") {
		t.Fatalf("DefaultJournaldCommand = %v", got)
	}
}

func TestJournaldCustomCommandAndOversizeLine(t *testing.T) {
	runner := &fakeRunner{
		steps: []func(context.Context) (Process, error){
			func(ctx context.Context) (Process, error) {
				return streamingProcess(ctx, []string{
					`{"MESSAGE":"` + strings.Repeat("y", 200) + `"}`,
					`{"MESSAGE":"visible"}`,
				}), nil
			},
		},
	}
	lines := startTestSource(t, &JournaldSource{
		Command:      func() []string { return []string{"journalctl", "--fake"} },
		Runner:       runner,
		MaxLineBytes: 48,
		OnError:      func(error) {},
	})
	waitLine(t, lines, "visible")
	calls := runner.Calls()
	if len(calls) == 0 || strings.Join(calls[0], " ") != "journalctl --fake" {
		t.Fatalf("custom command argv = %v", calls)
	}
}

func TestJournaldRestartsAfterExit(t *testing.T) {
	runner := &fakeRunner{
		steps: []func(context.Context) (Process, error){
			func(context.Context) (Process, error) {
				return exitingProcess([]string{`{"MESSAGE":"before crash"}`}, errors.New("exit status 1")), nil
			},
			func(context.Context) (Process, error) {
				return nil, errors.New("spawn failure")
			},
			func(context.Context) (Process, error) {
				return nil, nil
			},
			func(ctx context.Context) (Process, error) {
				return streamingProcess(ctx, []string{`{"MESSAGE":"after restart"}`}), nil
			},
		},
	}
	rec := newErrorRecorder()
	lines := startTestSource(t, &JournaldSource{
		Unit:           "sshd",
		Runner:         runner,
		InitialBackoff: 2 * time.Millisecond,
		MaxBackoff:     10 * time.Millisecond,
		OnError:        rec.record,
	})

	waitLine(t, lines, "before crash")
	waitLine(t, lines, "after restart")

	msgs := strings.Join(rec.messages(), "\n")
	if !strings.Contains(msgs, "exit status 1") {
		t.Errorf("missing process exit error, got: %s", msgs)
	}
	if !strings.Contains(msgs, "spawn failure") {
		t.Errorf("missing start error, got: %s", msgs)
	}
	if !strings.Contains(msgs, "nil process") {
		t.Errorf("missing nil process error, got: %s", msgs)
	}
	if calls := runner.Calls(); len(calls) < 4 {
		t.Fatalf("runner called %d times, want at least 4", len(calls))
	}
}

// Ensure the JSON decoding behavior for byte-array MESSAGE values is exercised
// independently of process streaming.
func TestJournaldDecodeMessageArray(t *testing.T) {
	raw, err := json.Marshal([]int{'O', 'K'})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	msg, err := decodeJournaldMessage(json.RawMessage(raw))
	if err != nil {
		t.Fatalf("decode array MESSAGE: %v", err)
	}
	if msg != "OK" {
		t.Fatalf("decoded MESSAGE = %q, want %q", msg, "OK")
	}
	bad, _ := json.Marshal([]int{300})
	if _, err := decodeJournaldMessage(json.RawMessage(bad)); err == nil {
		t.Error("out-of-range byte array should fail")
	}
}
