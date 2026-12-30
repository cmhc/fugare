package source

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/pathmatch"
)

func TestGlobTailFollowsExistingAndNewFiles(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "site-a.log")
	writeFile(t, first, "old-a\n")

	lines := startTestSource(t, &GlobTail{
		Pattern:      filepath.Join(dir, "*.log"),
		PollInterval: 5 * time.Millisecond,
	})
	time.Sleep(50 * time.Millisecond)
	expectNoLine(t, lines, 30*time.Millisecond)

	appendFile(t, first, "new-a\n")
	waitLine(t, lines, "new-a")

	// A file created after Start is read from the beginning.
	second := filepath.Join(dir, "site-b.log")
	writeFile(t, second, "first-b\n")
	waitLine(t, lines, "first-b")
	appendFile(t, second, "second-b\n")
	waitLine(t, lines, "second-b")

	// Directories matching the glob are ignored.
	if err := os.Mkdir(filepath.Join(dir, "ignored.log"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	appendFile(t, first, "new-a-2\n")
	waitLine(t, lines, "new-a-2")
}

func TestGlobTailReadsExistingFromBeginningWhenConfigured(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "existing.log")
	writeFile(t, path, "existing\n")
	lines := startTestSource(t, &GlobTail{
		Pattern:       filepath.Join(dir, "*.log"),
		PollInterval:  5 * time.Millisecond,
		FromBeginning: true,
	})
	waitLine(t, lines, "existing")
}

func TestGlobTailDecodesContainerLogs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "container-json.log")
	writeFile(t, path, "")
	lines := startTestSource(t, &GlobTail{
		Pattern:      filepath.Join(dir, "*-json.log"),
		PollInterval: 5 * time.Millisecond,
		Format:       FormatAuto,
	})
	record, err := json.Marshal(map[string]string{"log": testNginxLine + "\n", "stream": "stdout"})
	if err != nil {
		t.Fatalf("marshal docker log: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	appendFile(t, path, string(record)+"\n")
	waitLine(t, lines, testNginxLine)
}

func TestGlobTailExcludeSkipsLiteralAndGlobPaths(t *testing.T) {
	dir := t.TempDir()
	literal := filepath.Join(dir, "literal.log")
	globbed := filepath.Join(dir, "site-a.log")
	kept := filepath.Join(dir, "keep.log")
	writeFile(t, literal, "literal-old\n")
	writeFile(t, globbed, "glob-old\n")
	writeFile(t, kept, "keep-old\n")

	lines := startTestSource(t, &GlobTail{
		Pattern:       filepath.Join(dir, "*.log"),
		Exclude:       []string{literal, filepath.Join(dir, "site-*.log"), "["},
		PollInterval:  5 * time.Millisecond,
		FromBeginning: true,
	})
	waitLine(t, lines, "keep-old")
	expectNoLine(t, lines, 50*time.Millisecond)

	appendFile(t, literal, "literal-hidden\n")
	appendFile(t, globbed, "glob-hidden\n")
	appendFile(t, kept, "keep-new\n")
	waitLine(t, lines, "keep-new")
	expectNoLine(t, lines, 50*time.Millisecond)
}

func TestGlobTailExcludeAllExcludedStaysRunning(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.log"), "hidden\n")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lines := make(chan string, 16)
	done := make(chan error, 1)
	go func() {
		done <- (&GlobTail{
			Pattern:       filepath.Join(dir, "*.log"),
			Exclude:       []string{filepath.Join(dir, "*")},
			PollInterval:  5 * time.Millisecond,
			FromBeginning: true,
		}).Start(ctx, func(line string) { lines <- line })
	}()
	select {
	case err := <-done:
		t.Fatalf("GlobTail exited with all files excluded: %v", err)
	case got := <-lines:
		t.Fatalf("excluded file emitted line %q", got)
	case <-time.After(80 * time.Millisecond):
	}
	appendFile(t, filepath.Join(dir, "a.log"), "still-hidden\n")
	select {
	case got := <-lines:
		t.Fatalf("excluded file emitted line %q", got)
	case err := <-done:
		t.Fatalf("GlobTail exited while excluded file changed: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Start returned error after cancellation: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("GlobTail did not stop after cancellation")
	}
}

func TestGlobTailExcludeReadsNewUnexcludedFileFromBeginning(t *testing.T) {
	dir := t.TempDir()
	excluded := filepath.Join(dir, "a.log")
	writeFile(t, excluded, "")
	lines := startTestSource(t, &GlobTail{
		Pattern:      filepath.Join(dir, "*.log"),
		Exclude:      []string{excluded},
		PollInterval: 5 * time.Millisecond,
		RemoveGrace:  20 * time.Millisecond,
	})
	time.Sleep(30 * time.Millisecond)
	appendFile(t, excluded, "hidden\n")
	newFile := filepath.Join(dir, "b.log")
	writeFile(t, newFile, "new-first\nnew-second\n")
	waitLine(t, lines, "new-first")
	waitLine(t, lines, "new-second")
	expectNoLine(t, lines, 50*time.Millisecond)
}

func TestGlobTailExcludeIsExcludedSemantics(t *testing.T) {
	dir := t.TempDir()
	literal := filepath.Join(dir, "access.log")
	cases := []struct {
		name     string
		path     string
		patterns []string
		want     bool
	}{
		{name: "empty patterns", path: literal, want: false},
		{name: "cleaned literal", path: literal, patterns: []string{dir + "//./access.log"}, want: true},
		{name: "glob match", path: literal, patterns: []string{filepath.Join(dir, "*.log")}, want: true},
		{name: "glob no match", path: literal, patterns: []string{filepath.Join(dir, "*.err")}, want: false},
		{name: "invalid pattern ignored", path: literal, patterns: []string{"["}, want: false},
		{name: "invalid then valid", path: literal, patterns: []string{"[", literal}, want: true},
	}
	for _, tc := range cases {
		if got := pathmatch.IsExcluded(tc.path, tc.patterns); got != tc.want {
			t.Errorf("%s: IsExcluded(%q, %v) = %v, want %v", tc.name, tc.path, tc.patterns, got, tc.want)
		}
	}
}

func TestGlobTailValidation(t *testing.T) {
	emit := func(string) {}
	if err := (&GlobTail{Pattern: "["}).Start(context.Background(), emit); err == nil {
		t.Fatal("malformed glob pattern accepted")
	}
	if err := (&GlobTail{Pattern: "/tmp/*.log", Format: "bogus"}).Start(context.Background(), emit); err == nil {
		t.Fatal("unsupported format accepted")
	}
	if err := (&GlobTail{}).Start(context.Background(), emit); err == nil {
		t.Fatal("empty pattern accepted")
	}
}

func TestExpandPaths(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.log")
	b := filepath.Join(dir, "b.log")
	writeFile(t, a, "a\n")
	writeFile(t, b, "b\n")
	got, err := ExpandPaths(filepath.Join(dir, "*.log"))
	if err != nil {
		t.Fatalf("ExpandPaths: %v", err)
	}
	if len(got) != 2 || got[0] != a || got[1] != b {
		t.Fatalf("ExpandPaths = %v, want [%s %s]", got, a, b)
	}
	if got, err := ExpandPaths(filepath.Join(dir, "missing.log")); err != nil || len(got) != 0 {
		t.Fatalf("ExpandPaths missing = %v, %v", got, err)
	}
}
