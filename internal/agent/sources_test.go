package agent

import (
	"errors"
	"reflect"
	"testing"

	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/source"
)

func TestBuildLocalSourcesErrorHandlingAndFromBeginning(t *testing.T) {
	var seen []error
	// BuildLogSource is the shared constructor; fromBeginning and onError flow
	// through to the built runtime source.
	src, err := BuildLogSource(protocol.LogSource{
		Type:   protocol.LogSourceTypeFile,
		Path:   "/tmp/outside/app.log",
		Format: "raw",
	}, true, func(err error) { seen = append(seen, err) })
	if err != nil {
		t.Fatalf("BuildLogSource: %v", err)
	}
	ft, ok := src.(*source.FileTail)
	if !ok || !ft.FromBeginning || ft.Path != "/tmp/outside/app.log" || ft.Format != "raw" {
		t.Fatalf("file source = %+v", src)
	}
	boom := errors.New("boom")
	ft.OnError(boom)
	if !reflect.DeepEqual(seen, []error{boom}) {
		t.Fatalf("onError calls = %v, want %v", seen, []error{boom})
	}

	local, err := BuildLocalSources([]SourceConfig{{
		Type:          "file",
		Path:          "/tmp/outside/*.log",
		Format:        "docker",
		FromBeginning: true,
	}})
	if err != nil {
		t.Fatalf("BuildLocalSources: %v", err)
	}
	if len(local) != 1 || local[0].Source == nil {
		t.Fatalf("local = %+v", local)
	}
	if gt, ok := local[0].Source.(*source.GlobTail); !ok || !gt.FromBeginning || gt.Format != source.FormatDockerJSON || gt.OnError == nil {
		t.Fatalf("glob source = %+v", local[0].Source)
	}
}

func TestBuildManagedLogSourceValidationAndSharedBuilder(t *testing.T) {
	var errCount int
	onError := func(error) { errCount++ }

	// Managed sources are restricted to allowed path prefixes.
	allowed := []protocol.LogSource{
		{Type: protocol.LogSourceTypeFile, Path: "/var/log/app.log", Format: "raw"},
		{Type: protocol.LogSourceTypeFile, Path: "/www/wwwlogs/*.log", Exclude: []string{"/www/wwwlogs/error.log"}},
		{Type: protocol.LogSourceTypeFile, Path: "/var/lib/docker/containers/*/*-json.log", Format: "docker-json"},
		{Type: protocol.LogSourceTypeJournald, Unit: "nginx.service"},
	}
	for _, desc := range allowed {
		got, err := BuildManagedLogSource(desc, onError)
		if err != nil {
			t.Fatalf("BuildManagedLogSource(%+v): %v", desc, err)
		}
		want, err := BuildLogSource(desc, false, onError)
		if err != nil {
			t.Fatalf("BuildLogSource(%+v): %v", desc, err)
		}
		if reflect.TypeOf(got) != reflect.TypeOf(want) {
			t.Fatalf("managed type = %T, want %T", got, want)
		}
		switch g := got.(type) {
		case *source.FileTail:
			w := want.(*source.FileTail)
			if g.Path != w.Path || g.FromBeginning || g.Format != w.Format {
				t.Fatalf("managed file = %+v, want %+v", g, w)
			}
		case *source.GlobTail:
			w := want.(*source.GlobTail)
			if g.Pattern != w.Pattern || g.FromBeginning || g.Format != w.Format || !reflect.DeepEqual(g.Exclude, w.Exclude) {
				t.Fatalf("managed glob = %+v, want %+v", g, w)
			}
		case *source.JournaldSource:
			w := want.(*source.JournaldSource)
			if g.Unit != w.Unit {
				t.Fatalf("managed journald = %+v, want %+v", g, w)
			}
		}
	}

	rejected := []protocol.LogSource{
		{Type: protocol.LogSourceTypeFile, Path: "/tmp/outside.log", Format: "raw"},
		{Type: protocol.LogSourceTypeFile, Path: "/etc/passwd"},
		{Type: protocol.LogSourceTypeFile, Path: "/var/log/../etc/passwd"},
		{Type: protocol.LogSourceTypeFile, Path: "/var/log/nginx/*.log", Exclude: []string{"/tmp/outside.log"}},
		{Type: protocol.LogSourceTypeFile, Path: "/var/log/nginx/access.log", Exclude: []string{"/var/log/nginx/error.log"}},
		{Type: "unknown", Path: "/var/log/app.log"},
	}
	for _, desc := range rejected {
		if _, err := BuildManagedLogSource(desc, onError); err == nil {
			t.Fatalf("BuildManagedLogSource(%+v) succeeded, want managed validation error", desc)
		}
	}
	if errCount != 0 {
		t.Fatalf("onError calls = %d, want 0", errCount)
	}
}
