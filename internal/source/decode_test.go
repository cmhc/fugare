package source

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const testNginxLine = `182.253.139.242 - - [22/Dec/2026:00:43:30 +0800] "POST /xmlrpc.php HTTP/1.1" 200 439 "https://imhuchao.com/" "WordPress.com; https://wordpress.com"`

func TestNormalizeFormat(t *testing.T) {
	cases := map[string]string{
		"":            FormatAuto,
		"auto":        FormatAuto,
		" RAW ":       FormatRaw,
		"docker":      FormatDockerJSON,
		"json-file":   FormatDockerJSON,
		"docker-json": FormatDockerJSON,
		"cri":         FormatCRI,
	}
	for in, want := range cases {
		got, err := NormalizeFormat(in)
		if err != nil || got != want {
			t.Fatalf("NormalizeFormat(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := NormalizeFormat("syslog"); err == nil {
		t.Fatal("NormalizeFormat accepted an unknown format")
	}
}

func TestLineDecoderDockerJSON(t *testing.T) {
	record, err := json.Marshal(map[string]string{
		"log":    testNginxLine + "\n",
		"stream": "stdout",
		"time":   "2026-12-22T00:43:30.123456789Z",
	})
	if err != nil {
		t.Fatalf("marshal docker log: %v", err)
	}

	dec, err := NewLineDecoder(FormatAuto)
	if err != nil {
		t.Fatalf("NewLineDecoder: %v", err)
	}
	lines := dec.Decode(string(record))
	if len(lines) != 1 || lines[0] != testNginxLine {
		t.Fatalf("decoded docker record = %q, want %q", lines, testNginxLine)
	}

	// One Docker record can contain several log lines.
	multi, err := json.Marshal(map[string]string{"log": "first\nsecond\r\n\n", "stream": "stdout"})
	if err != nil {
		t.Fatalf("marshal multi-line docker log: %v", err)
	}
	lines = dec.Decode(string(multi))
	if len(lines) != 2 || lines[0] != "first" || lines[1] != "second" {
		t.Fatalf("decoded multi-line docker record = %q", lines)
	}

	// Non-JSON and unrelated JSON lines remain raw in auto mode.
	if got := dec.Decode(testNginxLine); len(got) != 1 || got[0] != testNginxLine {
		t.Fatalf("auto raw line = %q", got)
	}
	if got := dec.Decode(`{"msg":"hello"}`); len(got) != 1 || got[0] != `{"msg":"hello"}` {
		t.Fatalf("auto unrelated JSON line = %q", got)
	}

	strict, err := NewLineDecoder(FormatDockerJSON)
	if err != nil {
		t.Fatalf("NewLineDecoder(docker-json): %v", err)
	}
	if got := strict.Decode("not json"); len(got) != 0 {
		t.Fatalf("docker-json decoder emitted %q for invalid JSON", got)
	}
}

func TestLineDecoderCRIAndPartials(t *testing.T) {
	dec, err := NewLineDecoder(FormatAuto)
	if err != nil {
		t.Fatalf("NewLineDecoder: %v", err)
	}
	prefix := "2026-12-22T00:43:30.123456789Z stdout F "
	if got := dec.Decode(prefix + testNginxLine); len(got) != 1 || got[0] != testNginxLine {
		t.Fatalf("decoded CRI line = %q", got)
	}

	half := len(testNginxLine) / 2
	partial := "2026-12-22T00:43:30.123456789Z stdout P "
	if got := dec.Decode(partial + testNginxLine[:half]); len(got) != 0 {
		t.Fatalf("partial CRI emitted %q", got)
	}
	if got := dec.Decode(prefix + testNginxLine[half:]); len(got) != 1 || got[0] != testNginxLine {
		t.Fatalf("assembled CRI line = %q, want %q", got, testNginxLine)
	}

	if got := dec.Decode("not a cri line"); len(got) != 1 || got[0] != "not a cri line" {
		t.Fatalf("auto raw line = %q", got)
	}

	strict, err := NewLineDecoder(FormatCRI)
	if err != nil {
		t.Fatalf("NewLineDecoder(cri): %v", err)
	}
	if got := strict.Decode(prefix + "full"); len(got) != 1 || got[0] != "full" {
		t.Fatalf("strict CRI decode = %q", got)
	}
	if got := strict.Decode(strings.Repeat("x", 10)); len(got) != 0 {
		t.Fatalf("strict CRI accepted invalid line: %q", got)
	}
}

func TestFileTailDecodesDockerJSON(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/access-json.log"
	record, err := json.Marshal(map[string]string{"log": testNginxLine + "\n", "stream": "stdout"})
	if err != nil {
		t.Fatalf("marshal docker log: %v", err)
	}
	writeFile(t, path, "")
	lines := startTestSource(t, &FileTail{Path: path, PollInterval: 5 * time.Millisecond, Format: FormatAuto})
	time.Sleep(50 * time.Millisecond)
	appendFile(t, path, string(record)+"\n")
	waitLine(t, lines, testNginxLine)
}
