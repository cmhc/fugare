package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestReadRecentLogSourcesGlobAndDockerFormat(t *testing.T) {
	dir := t.TempDir()
	rawLine := `203.0.113.7 - - [21/Dec/2026:01:02:03 +0800] "GET /.env HTTP/1.1" 404 153 "-" "scanner"`
	record, err := json.Marshal(map[string]string{"log": rawLine + "\n", "stream": "stdout"})
	if err != nil {
		t.Fatalf("marshal docker log: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a-json.log"), []byte(string(record)+"\n"), 0o600); err != nil {
		t.Fatalf("write a: %v", err)
	}
	second := `203.0.113.8 - - [21/Dec/2026:01:02:04 +0800] "GET /xmlrpc.php HTTP/1.1" 200 439 "-" "scanner"`
	recordB, err := json.Marshal(map[string]string{"log": second + "\n", "stream": "stdout"})
	if err != nil {
		t.Fatalf("marshal docker log B: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b-json.log"), []byte(string(recordB)+"\n"), 0o600); err != nil {
		t.Fatalf("write b: %v", err)
	}
	lines, err := readRecentLogSources([]DryrunSource{{
		Path:   filepath.Join(dir, "*-json.log"),
		Format: "auto",
	}}, 100, 1<<20)
	if err != nil {
		t.Fatalf("readRecentLogSources: %v", err)
	}
	if len(lines) != 2 || lines[0] != rawLine || lines[1] != second {
		t.Fatalf("decoded lines = %q, want [%q %q]", lines, rawLine, second)
	}
}
