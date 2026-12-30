package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/fugare/fugare/internal/agent/state"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/source"
)

type fakeLogSource struct {
	key      string
	id       int
	starts   atomic.Int32
	active   atomic.Int32
	started  chan struct{}
	stopped  chan struct{}
	startOne sync.Once
	stopOne  sync.Once
	startErr error

	mu      sync.Mutex
	onError func(error)
	emit    func(line string)
}

func newFakeLogSource(key string, id int) *fakeLogSource {
	return &fakeLogSource{
		key:     key,
		id:      id,
		started: make(chan struct{}),
		stopped: make(chan struct{}),
	}
}

func (f *fakeLogSource) Start(ctx context.Context, emit func(line string)) error {
	f.mu.Lock()
	f.emit = emit
	f.mu.Unlock()
	f.starts.Add(1)
	f.active.Add(1)
	f.startOne.Do(func() { close(f.started) })
	defer f.stopOne.Do(func() { close(f.stopped) })
	defer f.active.Add(-1)
	if f.startErr != nil {
		return f.startErr
	}
	<-ctx.Done()
	return nil
}

func (f *fakeLogSource) reportError(err error) {
	f.mu.Lock()
	cb := f.onError
	f.mu.Unlock()
	if cb != nil {
		cb(err)
	}
}

func (f *fakeLogSource) emitLine(line string) {
	f.mu.Lock()
	cb := f.emit
	f.mu.Unlock()
	if cb != nil {
		cb(line)
	}
}

type fakeSourceFactory struct {
	mu      sync.Mutex
	created []*fakeLogSource
	next    int
	failKey string
	failErr error
}

func (f *fakeSourceFactory) Build(desc protocol.LogSource, onError func(error)) (source.LogSource, error) {
	key := fakeSourceKey(desc)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failKey != "" && f.failKey == key {
		return nil, f.failErr
	}
	f.next++
	src := newFakeLogSource(key, f.next)
	src.onError = onError
	f.created = append(f.created, src)
	return src, nil
}

func (f *fakeSourceFactory) setFail(key string, err error) {
	f.mu.Lock()
	f.failKey = key
	f.failErr = err
	f.mu.Unlock()
}

func (f *fakeSourceFactory) all() []*fakeLogSource {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*fakeLogSource(nil), f.created...)
}

func (f *fakeSourceFactory) startsFor(key string) int {
	total := 0
	for _, src := range f.all() {
		if src.key == key {
			total += int(src.starts.Load())
		}
	}
	return total
}

func (f *fakeSourceFactory) activeFor(key string) int {
	total := 0
	for _, src := range f.all() {
		if src.key == key {
			total += int(src.active.Load())
		}
	}
	return total
}

func (f *fakeSourceFactory) createdCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.created)
}

func fakeSourceKey(desc protocol.LogSource) string {
	if desc.Type == protocol.LogSourceTypeJournald {
		return "journald|" + desc.Unit
	}
	return desc.Type + "|" + desc.Path
}

func waitSourceManager(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func openSourceManagerStore(t *testing.T) (*state.Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.db")
	st, err := state.Open(path)
	if err != nil {
		t.Fatalf("open state: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, path
}

func sourceFile(path string, format string, exclude ...string) protocol.LogSource {
	return protocol.LogSource{
		Type:    protocol.LogSourceTypeFile,
		Path:    path,
		Format:  format,
		Exclude: exclude,
	}
}

func sourceJournald(unit string) protocol.LogSource {
	return protocol.LogSource{Type: protocol.LogSourceTypeJournald, Unit: unit}
}

func assertValidSourceStatus(t *testing.T, status protocol.LogSourcesStatus) {
	t.Helper()
	if err := status.Validate(); err != nil {
		t.Fatalf("log sources status invalid: %v (%+v)", err, status)
	}
}

func TestSourceManagerLocalStartup(t *testing.T) {
	st, _ := openSourceManagerStore(t)
	localFile := newFakeLogSource("local-file", 1)
	localJournald := newFakeLogSource("local-journald", 2)
	descriptors := []protocol.LogSource{
		sourceFile("/www/wwwlogs/local/*.log", "auto", "/www/wwwlogs/local/skip.log"),
		sourceJournald("sshd.service"),
	}
	m, err := NewSourceManager(context.Background(), SourceManagerOptions{
		State: st,
		LocalSources: []LocalLogSource{
			{Descriptor: descriptors[0], Source: localFile},
			{Descriptor: descriptors[1], Source: localJournald},
		},
	})
	if err != nil {
		t.Fatalf("NewSourceManager: %v", err)
	}
	waitSourceManager(t, "local sources to start", func() bool {
		return localFile.active.Load() == 1 && localJournald.active.Load() == 1
	})

	snap := m.Snapshot()
	if snap.Managed || snap.Revision != 0 || snap.Status != protocol.LogSourcesStatusApplied || snap.ErrorCode != "" || snap.Error != "" {
		t.Fatalf("local snapshot state = %+v", snap)
	}
	if !reflect.DeepEqual(snap.Sources, descriptors) {
		t.Fatalf("snapshot sources = %+v, want %+v", snap.Sources, descriptors)
	}
	if len(snap.DryrunSources) != 1 || snap.DryrunSources[0].Path != descriptors[0].Path || !reflect.DeepEqual(snap.DryrunSources[0].Exclude, descriptors[0].Exclude) {
		t.Fatalf("snapshot dryrun sources = %+v", snap.DryrunSources)
	}
	if len(snap.NginxConfigured) != 1 || snap.NginxConfigured[0].Path != descriptors[0].Path || !reflect.DeepEqual(snap.NginxConfigured[0].Exclude, descriptors[0].Exclude) {
		t.Fatalf("snapshot nginx configured = %+v", snap.NginxConfigured)
	}
	assertValidSourceStatus(t, m.Status())

	if err := m.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if localFile.active.Load() != 0 || localJournald.active.Load() != 0 {
		t.Fatalf("sources still active after Close: file=%d journald=%d", localFile.active.Load(), localJournald.active.Load())
	}
}

func TestSourceManagerLocalDescriptorsDeriveDryrunAndNginx(t *testing.T) {
	st, _ := openSourceManagerStore(t)
	local := newFakeLogSource("local", 1)
	descriptor := sourceFile("/www/wwwlogs/*.log", "auto", "/www/wwwlogs/skip.log")
	m, err := NewSourceManager(context.Background(), SourceManagerOptions{
		State: st,
		LocalSources: []LocalLogSource{{
			Descriptor: descriptor,
			Source:     local,
		}},
	})
	if err != nil {
		t.Fatalf("NewSourceManager: %v", err)
	}
	defer m.Close()
	waitSourceManager(t, "local source", func() bool { return local.active.Load() == 1 })
	snap := m.Snapshot()
	if snap.Managed {
		t.Fatalf("managed = true, want false")
	}
	if len(snap.DryrunSources) != 1 || !reflect.DeepEqual(snap.DryrunSources[0].Exclude, []string{"/www/wwwlogs/skip.log"}) {
		t.Fatalf("derived dryrun sources = %+v", snap.DryrunSources)
	}
	if len(snap.NginxConfigured) != 1 || !reflect.DeepEqual(snap.NginxConfigured[0].Exclude, []string{"/www/wwwlogs/skip.log"}) {
		t.Fatalf("derived nginx configured = %+v", snap.NginxConfigured)
	}
}

func TestSourceManagerFirstApplyReplacesLocal(t *testing.T) {
	st, _ := openSourceManagerStore(t)
	local := newFakeLogSource("local", 1)
	factory := &fakeSourceFactory{}
	m, err := NewSourceManager(context.Background(), SourceManagerOptions{
		State: st,
		LocalSources: []LocalLogSource{{
			Descriptor: sourceFile("/www/wwwlogs/local.log", "raw"),
			Source:     local,
		}},
		BuildManagedSource: factory.Build,
	})
	if err != nil {
		t.Fatalf("NewSourceManager: %v", err)
	}
	defer m.Close()
	waitSourceManager(t, "local source", func() bool { return local.active.Load() == 1 })

	cfg := protocol.LogSourcesConfig{
		Revision: 1,
		Sources: []protocol.LogSource{
			sourceFile("/var/log/a.log", "raw"),
			sourceFile("/var/log/nginx/*.log", "auto", "/var/log/nginx/error.log"),
			sourceJournald("sshd.service"),
		},
	}
	if err := m.Apply(cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	waitSourceManager(t, "managed sources", func() bool {
		return factory.activeFor("file|/var/log/a.log") == 1 &&
			factory.activeFor("file|/var/log/nginx/*.log") == 1 &&
			factory.activeFor("journald|sshd.service") == 1
	})
	if local.active.Load() != 0 {
		t.Fatalf("local source active = %d after managed apply", local.active.Load())
	}

	snap := m.Snapshot()
	if !snap.Managed || snap.Revision != 1 || snap.Status != protocol.LogSourcesStatusApplied || snap.ErrorCode != "" || snap.Error != "" {
		t.Fatalf("managed snapshot state = %+v", snap)
	}
	if !reflect.DeepEqual(snap.Sources, cfg.Sources) {
		t.Fatalf("snapshot sources = %+v, want %+v", snap.Sources, cfg.Sources)
	}
	if len(snap.DryrunSources) != 2 {
		t.Fatalf("dryrun sources = %+v, want 2 file sources", snap.DryrunSources)
	}
	if snap.DryrunSources[1].Path != "/var/log/nginx/*.log" || !reflect.DeepEqual(snap.DryrunSources[1].Exclude, []string{"/var/log/nginx/error.log"}) {
		t.Fatalf("glob dryrun source = %+v", snap.DryrunSources[1])
	}
	if len(snap.NginxConfigured) != 2 {
		t.Fatalf("nginx configured = %+v, want 2 file sources", snap.NginxConfigured)
	}
	assertValidSourceStatus(t, m.Status())

	raw, ok, err := st.GetMeta(context.Background(), LogSourcesMetaKey)
	if err != nil || !ok {
		t.Fatalf("GetMeta ok=%v err=%v", ok, err)
	}
	var stored protocol.LogSourcesConfig
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		t.Fatalf("unmarshal stored meta: %v", err)
	}
	if !reflect.DeepEqual(stored, cfg) {
		t.Fatalf("stored config = %+v, want %+v", stored, cfg)
	}
}

func TestSourceManagerReapplySameConfigDoesNotRestart(t *testing.T) {
	st, _ := openSourceManagerStore(t)
	factory := &fakeSourceFactory{}
	m, err := NewSourceManager(context.Background(), SourceManagerOptions{
		State:              st,
		BuildManagedSource: factory.Build,
	})
	if err != nil {
		t.Fatalf("NewSourceManager: %v", err)
	}
	defer m.Close()

	sources := []protocol.LogSource{
		sourceFile("/var/log/a.log", "raw"),
		sourceFile("/var/log/nginx/*.log", "auto", "/var/log/nginx/error.log"),
	}
	if err := m.Apply(protocol.LogSourcesConfig{Revision: 1, Sources: sources}); err != nil {
		t.Fatalf("Apply rev1: %v", err)
	}
	waitSourceManager(t, "rev1 sources", func() bool {
		return factory.activeFor("file|/var/log/a.log") == 1 &&
			factory.activeFor("file|/var/log/nginx/*.log") == 1
	})

	if err := m.Apply(protocol.LogSourcesConfig{Revision: 2, Sources: sources}); err != nil {
		t.Fatalf("Apply rev2: %v", err)
	}
	if got := factory.startsFor("file|/var/log/a.log"); got != 1 {
		t.Fatalf("literal source starts = %d, want 1", got)
	}
	if got := factory.startsFor("file|/var/log/nginx/*.log"); got != 1 {
		t.Fatalf("glob source starts = %d, want 1", got)
	}
	snap := m.Snapshot()
	if !snap.Managed || snap.Revision != 2 || snap.Status != protocol.LogSourcesStatusApplied {
		t.Fatalf("snapshot after same apply = %+v", snap)
	}
	raw, ok, err := st.GetMeta(context.Background(), LogSourcesMetaKey)
	if err != nil || !ok {
		t.Fatalf("GetMeta ok=%v err=%v", ok, err)
	}
	var stored protocol.LogSourcesConfig
	if err := json.Unmarshal([]byte(raw), &stored); err != nil || stored.Revision != 2 {
		t.Fatalf("stored meta revision=%d err=%v", stored.Revision, err)
	}
}

func TestSourceManagerAddRemoveSources(t *testing.T) {
	st, _ := openSourceManagerStore(t)
	factory := &fakeSourceFactory{}
	m, err := NewSourceManager(context.Background(), SourceManagerOptions{
		State:              st,
		BuildManagedSource: factory.Build,
	})
	if err != nil {
		t.Fatalf("NewSourceManager: %v", err)
	}
	defer m.Close()

	a := sourceFile("/var/log/a.log", "raw")
	b := sourceFile("/var/log/b.log", "raw")
	c := sourceFile("/var/log/c.log", "raw")
	if err := m.Apply(protocol.LogSourcesConfig{Revision: 1, Sources: []protocol.LogSource{a, b}}); err != nil {
		t.Fatalf("Apply rev1: %v", err)
	}
	waitSourceManager(t, "a and b", func() bool {
		return factory.activeFor("file|/var/log/a.log") == 1 && factory.activeFor("file|/var/log/b.log") == 1
	})
	if err := m.Apply(protocol.LogSourcesConfig{Revision: 2, Sources: []protocol.LogSource{a, c}}); err != nil {
		t.Fatalf("Apply rev2: %v", err)
	}
	waitSourceManager(t, "a and c", func() bool {
		return factory.activeFor("file|/var/log/a.log") == 1 &&
			factory.activeFor("file|/var/log/c.log") == 1 &&
			factory.activeFor("file|/var/log/b.log") == 0
	})
	if got := factory.startsFor("file|/var/log/a.log"); got != 1 {
		t.Fatalf("unchanged a starts = %d, want 1", got)
	}
	if got := factory.startsFor("file|/var/log/b.log"); got != 1 {
		t.Fatalf("removed b starts = %d, want 1", got)
	}
	if got := factory.startsFor("file|/var/log/c.log"); got != 1 {
		t.Fatalf("added c starts = %d, want 1", got)
	}
	snap := m.Snapshot()
	if len(snap.Sources) != 2 || snap.Sources[0].Path != a.Path || snap.Sources[1].Path != c.Path {
		t.Fatalf("snapshot sources = %+v", snap.Sources)
	}
}

func TestSourceManagerExcludeChangeRestartsGlob(t *testing.T) {
	st, _ := openSourceManagerStore(t)
	factory := &fakeSourceFactory{}
	m, err := NewSourceManager(context.Background(), SourceManagerOptions{
		State:              st,
		BuildManagedSource: factory.Build,
	})
	if err != nil {
		t.Fatalf("NewSourceManager: %v", err)
	}
	defer m.Close()

	literal := sourceFile("/var/log/keep.log", "raw")
	globKey := "file|/var/log/nginx/*.log"
	if err := m.Apply(protocol.LogSourcesConfig{
		Revision: 1,
		Sources: []protocol.LogSource{
			literal,
			sourceFile("/var/log/nginx/*.log", "auto", "/var/log/nginx/a.log"),
		},
	}); err != nil {
		t.Fatalf("Apply rev1: %v", err)
	}
	waitSourceManager(t, "initial sources", func() bool {
		return factory.activeFor("file|/var/log/keep.log") == 1 && factory.activeFor(globKey) == 1
	})
	if err := m.Apply(protocol.LogSourcesConfig{
		Revision: 2,
		Sources: []protocol.LogSource{
			literal,
			sourceFile("/var/log/nginx/*.log", "auto", "/var/log/nginx/b.log"),
		},
	}); err != nil {
		t.Fatalf("Apply rev2: %v", err)
	}
	waitSourceManager(t, "restarted glob", func() bool {
		return factory.startsFor(globKey) == 2 && factory.activeFor(globKey) == 1
	})
	if got := factory.startsFor("file|/var/log/keep.log"); got != 1 {
		t.Fatalf("literal starts = %d, want 1", got)
	}
	snap := m.Snapshot()
	if len(snap.DryrunSources) != 2 || !reflect.DeepEqual(snap.DryrunSources[1].Exclude, []string{"/var/log/nginx/b.log"}) {
		t.Fatalf("dryrun exclude after change = %+v", snap.DryrunSources)
	}
}

func TestSourceManagerEmptySourcesStopAll(t *testing.T) {
	st, _ := openSourceManagerStore(t)
	factory := &fakeSourceFactory{}
	m, err := NewSourceManager(context.Background(), SourceManagerOptions{
		State:              st,
		BuildManagedSource: factory.Build,
	})
	if err != nil {
		t.Fatalf("NewSourceManager: %v", err)
	}
	defer m.Close()

	if err := m.Apply(protocol.LogSourcesConfig{
		Revision: 1,
		Sources:  []protocol.LogSource{sourceFile("/var/log/a.log", "raw"), sourceJournald("sshd.service")},
	}); err != nil {
		t.Fatalf("Apply rev1: %v", err)
	}
	waitSourceManager(t, "sources", func() bool {
		return factory.activeFor("file|/var/log/a.log") == 1 && factory.activeFor("journald|sshd.service") == 1
	})
	if err := m.Apply(protocol.LogSourcesConfig{Revision: 2, Sources: []protocol.LogSource{}}); err != nil {
		t.Fatalf("Apply empty: %v", err)
	}
	if factory.activeFor("file|/var/log/a.log") != 0 || factory.activeFor("journald|sshd.service") != 0 {
		t.Fatalf("sources still active after empty apply")
	}
	snap := m.Snapshot()
	if !snap.Managed || snap.Revision != 2 || snap.Status != protocol.LogSourcesStatusApplied {
		t.Fatalf("snapshot = %+v", snap)
	}
	if len(snap.Sources) != 0 || len(snap.DryrunSources) != 0 || len(snap.NginxConfigured) != 0 {
		t.Fatalf("empty apply snapshot sources=%+v dryrun=%+v nginx=%+v", snap.Sources, snap.DryrunSources, snap.NginxConfigured)
	}
	assertValidSourceStatus(t, m.Status())
}

func TestSourceManagerFirstApplyInvalidPathKeepsLocal(t *testing.T) {
	st, _ := openSourceManagerStore(t)
	local := newFakeLogSource("local", 1)
	factory := &fakeSourceFactory{}
	localDesc := sourceFile("/www/wwwlogs/local.log", "raw")
	m, err := NewSourceManager(context.Background(), SourceManagerOptions{
		State: st,
		LocalSources: []LocalLogSource{{
			Descriptor: localDesc,
			Source:     local,
		}},
		BuildManagedSource: factory.Build,
	})
	if err != nil {
		t.Fatalf("NewSourceManager: %v", err)
	}
	defer m.Close()
	waitSourceManager(t, "local source", func() bool { return local.active.Load() == 1 })

	err = m.Apply(protocol.LogSourcesConfig{
		Revision: 4,
		Sources:  []protocol.LogSource{sourceFile("/tmp/evil.log", "raw")},
	})
	if err == nil {
		t.Fatalf("Apply invalid path succeeded")
	}
	if factory.createdCount() != 0 {
		t.Fatalf("builder called %d times for invalid config", factory.createdCount())
	}
	if local.active.Load() != 1 {
		t.Fatalf("local source stopped after failed first apply")
	}
	snap := m.Snapshot()
	if snap.Managed || snap.Revision != 4 || snap.Status != protocol.LogSourcesStatusFailed || snap.ErrorCode != protocol.ErrCodeValidationError || snap.Error == "" {
		t.Fatalf("failed first apply snapshot = %+v", snap)
	}
	if !reflect.DeepEqual(snap.Sources, []protocol.LogSource{localDesc}) {
		t.Fatalf("failed first apply sources = %+v", snap.Sources)
	}
	assertValidSourceStatus(t, m.Status())
	if _, ok, err := st.GetMeta(context.Background(), LogSourcesMetaKey); err != nil || ok {
		t.Fatalf("meta written on failed apply: ok=%v err=%v", ok, err)
	}
}

func TestSourceManagerSecondApplyInvalidPathKeepsManaged(t *testing.T) {
	st, _ := openSourceManagerStore(t)
	factory := &fakeSourceFactory{}
	m, err := NewSourceManager(context.Background(), SourceManagerOptions{
		State:              st,
		BuildManagedSource: factory.Build,
	})
	if err != nil {
		t.Fatalf("NewSourceManager: %v", err)
	}
	defer m.Close()

	good := sourceFile("/var/log/a.log", "raw")
	if err := m.Apply(protocol.LogSourcesConfig{Revision: 1, Sources: []protocol.LogSource{good}}); err != nil {
		t.Fatalf("Apply rev1: %v", err)
	}
	waitSourceManager(t, "good source", func() bool { return factory.activeFor("file|/var/log/a.log") == 1 })

	if err := m.Apply(protocol.LogSourcesConfig{
		Revision: 2,
		Sources:  []protocol.LogSource{sourceFile("/var/log/../etc/passwd", "raw")},
	}); err == nil {
		t.Fatalf("Apply invalid path succeeded")
	}
	if factory.activeFor("file|/var/log/a.log") != 1 || factory.startsFor("file|/var/log/a.log") != 1 {
		t.Fatalf("old managed source stopped after failed second apply")
	}
	snap := m.Snapshot()
	if !snap.Managed || snap.Revision != 2 || snap.Status != protocol.LogSourcesStatusFailed || snap.ErrorCode != protocol.ErrCodeValidationError || snap.Error == "" {
		t.Fatalf("failed second apply snapshot = %+v", snap)
	}
	if len(snap.Sources) != 1 || snap.Sources[0].Path != good.Path {
		t.Fatalf("failed second apply sources = %+v", snap.Sources)
	}
	assertValidSourceStatus(t, m.Status())

	raw, ok, err := st.GetMeta(context.Background(), LogSourcesMetaKey)
	if err != nil || !ok {
		t.Fatalf("GetMeta ok=%v err=%v", ok, err)
	}
	var stored protocol.LogSourcesConfig
	if err := json.Unmarshal([]byte(raw), &stored); err != nil || stored.Revision != 1 {
		t.Fatalf("stored meta revision=%d err=%v, want 1", stored.Revision, err)
	}
}

func TestSourceManagerRecordFailure(t *testing.T) {
	st, _ := openSourceManagerStore(t)
	local := newFakeLogSource("local", 1)
	localDesc := sourceFile("/www/wwwlogs/local.log", "raw")
	factory := &fakeSourceFactory{}
	m, err := NewSourceManager(context.Background(), SourceManagerOptions{
		State: st,
		LocalSources: []LocalLogSource{{
			Descriptor: localDesc,
			Source:     local,
		}},
		BuildManagedSource: factory.Build,
	})
	if err != nil {
		t.Fatalf("NewSourceManager: %v", err)
	}
	defer m.Close()
	waitSourceManager(t, "local source", func() bool { return local.active.Load() == 1 })

	m.RecordFailure(5, protocol.ErrCodeValidationError, errors.New("bad config"))
	if local.active.Load() != 1 {
		t.Fatalf("RecordFailure stopped local source")
	}
	snap := m.Snapshot()
	if snap.Managed || snap.Revision != 5 || snap.Status != protocol.LogSourcesStatusFailed || snap.ErrorCode != protocol.ErrCodeValidationError || snap.Error != "bad config" {
		t.Fatalf("recorded failure snapshot = %+v", snap)
	}
	assertValidSourceStatus(t, m.Status())
	if _, ok, err := st.GetMeta(context.Background(), LogSourcesMetaKey); err != nil || ok {
		t.Fatalf("RecordFailure wrote meta: ok=%v err=%v", ok, err)
	}

	// revision <= 0 is ignored.
	m.RecordFailure(0, protocol.ErrCodeInternal, errors.New("ignored"))
	snap = m.Snapshot()
	if snap.Revision != 5 || snap.ErrorCode != protocol.ErrCodeValidationError || snap.Error != "bad config" {
		t.Fatalf("RecordFailure(0) changed snapshot = %+v", snap)
	}

	good := sourceFile("/var/log/a.log", "raw")
	if err := m.Apply(protocol.LogSourcesConfig{Revision: 1, Sources: []protocol.LogSource{good}}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	waitSourceManager(t, "managed source", func() bool { return factory.activeFor("file|/var/log/a.log") == 1 })

	m.RecordFailure(3, protocol.ErrCodeInternal, errors.New("apply failed"))
	if factory.activeFor("file|/var/log/a.log") != 1 {
		t.Fatalf("RecordFailure stopped managed source")
	}
	snap = m.Snapshot()
	if !snap.Managed || snap.Revision != 3 || snap.Status != protocol.LogSourcesStatusFailed || snap.ErrorCode != protocol.ErrCodeInternal || snap.Error != "apply failed" {
		t.Fatalf("recorded managed failure snapshot = %+v", snap)
	}
	if len(snap.Sources) != 1 || snap.Sources[0].Path != good.Path {
		t.Fatalf("recorded managed failure sources = %+v", snap.Sources)
	}
	assertValidSourceStatus(t, m.Status())
	raw, ok, err := st.GetMeta(context.Background(), LogSourcesMetaKey)
	if err != nil || !ok {
		t.Fatalf("GetMeta ok=%v err=%v", ok, err)
	}
	var stored protocol.LogSourcesConfig
	if err := json.Unmarshal([]byte(raw), &stored); err != nil || stored.Revision != 1 {
		t.Fatalf("meta changed by RecordFailure: revision=%d err=%v", stored.Revision, err)
	}
}

func TestSourceManagerPersistedConfigRestarts(t *testing.T) {
	st, dbPath := openSourceManagerStore(t)
	factory1 := &fakeSourceFactory{}
	m1, err := NewSourceManager(context.Background(), SourceManagerOptions{
		State:              st,
		BuildManagedSource: factory1.Build,
	})
	if err != nil {
		t.Fatalf("NewSourceManager first: %v", err)
	}
	cfg := protocol.LogSourcesConfig{
		Revision: 7,
		Sources: []protocol.LogSource{
			sourceFile("/var/log/a.log", "raw"),
			sourceFile("/var/log/nginx/*.log", "auto", "/var/log/nginx/error.log"),
		},
	}
	if err := m1.Apply(cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	waitSourceManager(t, "first manager sources", func() bool {
		return factory1.activeFor("file|/var/log/a.log") == 1 &&
			factory1.activeFor("file|/var/log/nginx/*.log") == 1
	})
	if err := m1.Close(); err != nil {
		t.Fatalf("Close first: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close store: %v", err)
	}

	st2, err := state.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen state: %v", err)
	}
	defer st2.Close()
	local := newFakeLogSource("local", 1)
	factory2 := &fakeSourceFactory{}
	m2, err := NewSourceManager(context.Background(), SourceManagerOptions{
		State: st2,
		LocalSources: []LocalLogSource{{
			Descriptor: sourceFile("/www/wwwlogs/local.log", "raw"),
			Source:     local,
		}},
		BuildManagedSource: factory2.Build,
	})
	if err != nil {
		t.Fatalf("NewSourceManager restart: %v", err)
	}
	defer m2.Close()
	waitSourceManager(t, "restarted managed sources", func() bool {
		return factory2.activeFor("file|/var/log/a.log") == 1 &&
			factory2.activeFor("file|/var/log/nginx/*.log") == 1
	})
	if local.active.Load() != 0 || local.starts.Load() != 0 {
		t.Fatalf("local source started despite persisted managed config")
	}
	snap := m2.Snapshot()
	if !snap.Managed || snap.Revision != 7 || snap.Status != protocol.LogSourcesStatusApplied {
		t.Fatalf("restarted snapshot = %+v", snap)
	}
	if !reflect.DeepEqual(snap.Sources, cfg.Sources) {
		t.Fatalf("restarted sources = %+v, want %+v", snap.Sources, cfg.Sources)
	}
	assertValidSourceStatus(t, m2.Status())
}

func TestSourceManagerCorruptMetaFallsBackToLocal(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{name: "malformed json", raw: "{not-json"},
		{name: "invalid config", raw: `{"revision":1,"sources":[{"type":"file","path":"/tmp/not-allowed.log"}]}`},
		{name: "zero revision", raw: `{"revision":0,"sources":[]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, _ := openSourceManagerStore(t)
			if err := st.SetMeta(context.Background(), LogSourcesMetaKey, tc.raw); err != nil {
				t.Fatalf("SetMeta: %v", err)
			}
			local := newFakeLogSource("local", 1)
			localDesc := sourceFile("/www/wwwlogs/local.log", "raw")
			factory := &fakeSourceFactory{}
			m, err := NewSourceManager(context.Background(), SourceManagerOptions{
				State: st,
				LocalSources: []LocalLogSource{{
					Descriptor: localDesc,
					Source:     local,
				}},
				BuildManagedSource: factory.Build,
			})
			if err != nil {
				t.Fatalf("NewSourceManager: %v", err)
			}
			defer m.Close()
			waitSourceManager(t, "local fallback", func() bool { return local.active.Load() == 1 })
			if factory.createdCount() != 0 {
				t.Fatalf("builder used for corrupt meta")
			}
			snap := m.Snapshot()
			if snap.Managed || snap.Revision != 0 || snap.Status != protocol.LogSourcesStatusApplied || snap.ErrorCode != "" || snap.Error != "" {
				t.Fatalf("fallback snapshot = %+v", snap)
			}
			if !reflect.DeepEqual(snap.Sources, []protocol.LogSource{localDesc}) {
				t.Fatalf("fallback sources = %+v", snap.Sources)
			}
			assertValidSourceStatus(t, m.Status())
		})
	}
}

func TestSourceManagerReportNormalization(t *testing.T) {
	st, _ := openSourceManagerStore(t)
	var logs bytes.Buffer
	logger := log.New(&logs, "", 0)
	descriptors := []protocol.LogSource{
		sourceFile("/var/log/dup.log", "raw"),
		sourceFile("/var/log/dup.log", "auto"),
		{Type: protocol.LogSourceTypeFile, Path: ""},
		{Type: "unsupported", Path: "/var/log/bad.log"},
	}
	for i := 0; i < 70; i++ {
		descriptors = append(descriptors, sourceFile(fmt.Sprintf("/var/log/s%03d.log", i), "auto"))
	}
	local := make([]LocalLogSource, 0, len(descriptors))
	for _, desc := range descriptors {
		local = append(local, LocalLogSource{Descriptor: desc})
	}
	m, err := NewSourceManager(context.Background(), SourceManagerOptions{
		State:        st,
		Logger:       logger,
		LocalSources: local,
	})
	if err != nil {
		t.Fatalf("NewSourceManager: %v", err)
	}
	defer m.Close()

	longErr := strings.Repeat("界", 300) + "\n\x00tail"
	m.RecordFailure(9, protocol.ErrCodeInternal, errors.New(longErr))
	status := m.Status()
	if len(status.Sources) != protocol.MaxLogSources {
		t.Fatalf("normalized sources = %d, want %d", len(status.Sources), protocol.MaxLogSources)
	}
	if status.Sources[0].Format != "raw" {
		t.Fatalf("duplicate identity did not keep first entry: %+v", status.Sources[0])
	}
	seen := make(map[string]struct{}, len(status.Sources))
	for _, src := range status.Sources {
		if err := src.Validate(); err != nil {
			t.Fatalf("normalized source invalid: %v", err)
		}
		key := descriptorIdentity(src)
		if _, dup := seen[key]; dup {
			t.Fatalf("normalized source duplicate identity %q", key)
		}
		seen[key] = struct{}{}
	}
	if len(status.Error) > protocol.MaxLogSourceErrorBytes || !utf8.ValidString(status.Error) || strings.TrimSpace(status.Error) == "" {
		t.Fatalf("normalized error = %q (len=%d)", status.Error, len(status.Error))
	}
	for _, r := range status.Error {
		if unicode.IsControl(r) {
			t.Fatalf("normalized error contains control character %q", r)
		}
	}
	if status.Status != protocol.LogSourcesStatusFailed || status.Revision != 9 || status.ErrorCode != protocol.ErrCodeInternal {
		t.Fatalf("normalized status = %+v", status)
	}
	assertValidSourceStatus(t, status)
	if !strings.Contains(logs.String(), "skip invalid reported log source") {
		t.Fatalf("invalid source skip not logged: %q", logs.String())
	}
	if !strings.Contains(logs.String(), "truncated") {
		t.Fatalf("truncation not logged: %q", logs.String())
	}
}

func TestSourceManagerParentContextCancelStopsAll(t *testing.T) {
	t.Run("local", func(t *testing.T) {
		st, _ := openSourceManagerStore(t)
		local := newFakeLogSource("local", 1)
		ctx, cancel := context.WithCancel(context.Background())
		m, err := NewSourceManager(ctx, SourceManagerOptions{
			State: st,
			LocalSources: []LocalLogSource{{
				Descriptor: protocol.LogSource{},
				Source:     local,
			}},
		})
		if err != nil {
			t.Fatalf("NewSourceManager: %v", err)
		}
		defer m.Close()
		waitSourceManager(t, "local source", func() bool { return local.active.Load() == 1 })
		cancel()
		waitSourceManager(t, "local source stop", func() bool { return local.active.Load() == 0 })
		select {
		case <-local.stopped:
		default:
			t.Fatalf("local source not stopped after context cancel")
		}
	})

	t.Run("managed", func(t *testing.T) {
		st, _ := openSourceManagerStore(t)
		factory := &fakeSourceFactory{}
		ctx, cancel := context.WithCancel(context.Background())
		m, err := NewSourceManager(ctx, SourceManagerOptions{
			State:              st,
			BuildManagedSource: factory.Build,
		})
		if err != nil {
			t.Fatalf("NewSourceManager: %v", err)
		}
		defer m.Close()
		if err := m.Apply(protocol.LogSourcesConfig{
			Revision: 1,
			Sources: []protocol.LogSource{
				sourceFile("/var/log/a.log", "raw"),
				sourceJournald("sshd.service"),
			},
		}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		waitSourceManager(t, "managed sources", func() bool {
			return factory.activeFor("file|/var/log/a.log") == 1 && factory.activeFor("journald|sshd.service") == 1
		})
		cancel()
		waitSourceManager(t, "managed sources stop", func() bool {
			return factory.activeFor("file|/var/log/a.log") == 0 && factory.activeFor("journald|sshd.service") == 0
		})
		for _, src := range factory.all() {
			select {
			case <-src.stopped:
			default:
				t.Fatalf("managed source %d not stopped after context cancel", src.id)
			}
		}
	})
}

func TestSourceManagerPersistAndBuildFailure(t *testing.T) {
	t.Run("persist failure", func(t *testing.T) {
		st, _ := openSourceManagerStore(t)
		factory := &fakeSourceFactory{}
		m, err := NewSourceManager(context.Background(), SourceManagerOptions{
			State:              st,
			BuildManagedSource: factory.Build,
		})
		if err != nil {
			t.Fatalf("NewSourceManager: %v", err)
		}
		defer m.Close()
		if err := m.Apply(protocol.LogSourcesConfig{
			Revision: 1,
			Sources:  []protocol.LogSource{sourceFile("/var/log/a.log", "raw")},
		}); err != nil {
			t.Fatalf("Apply rev1: %v", err)
		}
		waitSourceManager(t, "source a", func() bool { return factory.activeFor("file|/var/log/a.log") == 1 })
		if err := st.Close(); err != nil {
			t.Fatalf("close store: %v", err)
		}
		if err := m.Apply(protocol.LogSourcesConfig{
			Revision: 2,
			Sources:  []protocol.LogSource{sourceFile("/var/log/b.log", "raw")},
		}); err == nil {
			t.Fatalf("Apply with closed store succeeded")
		}
		if factory.activeFor("file|/var/log/a.log") != 1 || factory.startsFor("file|/var/log/a.log") != 1 {
			t.Fatalf("old source stopped after persist failure")
		}
		if factory.activeFor("file|/var/log/b.log") != 0 {
			t.Fatalf("new source started after persist failure")
		}
		snap := m.Snapshot()
		if !snap.Managed || snap.Revision != 2 || snap.Status != protocol.LogSourcesStatusFailed || snap.ErrorCode != protocol.ErrCodeInternal || snap.Error == "" {
			t.Fatalf("persist failure snapshot = %+v", snap)
		}
		if len(snap.Sources) != 1 || snap.Sources[0].Path != "/var/log/a.log" {
			t.Fatalf("persist failure sources = %+v", snap.Sources)
		}
		assertValidSourceStatus(t, m.Status())
	})

	t.Run("build failure", func(t *testing.T) {
		st, _ := openSourceManagerStore(t)
		factory := &fakeSourceFactory{}
		m, err := NewSourceManager(context.Background(), SourceManagerOptions{
			State:              st,
			BuildManagedSource: factory.Build,
		})
		if err != nil {
			t.Fatalf("NewSourceManager: %v", err)
		}
		defer m.Close()
		if err := m.Apply(protocol.LogSourcesConfig{
			Revision: 1,
			Sources:  []protocol.LogSource{sourceFile("/var/log/a.log", "raw")},
		}); err != nil {
			t.Fatalf("Apply rev1: %v", err)
		}
		waitSourceManager(t, "source a", func() bool { return factory.activeFor("file|/var/log/a.log") == 1 })
		factory.setFail("file|/var/log/b.log", errors.New("boom"))
		if err := m.Apply(protocol.LogSourcesConfig{
			Revision: 2,
			Sources:  []protocol.LogSource{sourceFile("/var/log/b.log", "raw")},
		}); err == nil {
			t.Fatalf("Apply with builder failure succeeded")
		}
		if factory.activeFor("file|/var/log/a.log") != 1 || factory.activeFor("file|/var/log/b.log") != 0 {
			t.Fatalf("sources changed after build failure")
		}
		snap := m.Snapshot()
		if !snap.Managed || snap.Revision != 2 || snap.Status != protocol.LogSourcesStatusFailed || snap.ErrorCode != protocol.ErrCodeInternal {
			t.Fatalf("build failure snapshot = %+v", snap)
		}
		if len(snap.Sources) != 1 || snap.Sources[0].Path != "/var/log/a.log" {
			t.Fatalf("build failure sources = %+v", snap.Sources)
		}
		assertValidSourceStatus(t, m.Status())
		raw, ok, err := st.GetMeta(context.Background(), LogSourcesMetaKey)
		if err != nil || !ok {
			t.Fatalf("GetMeta ok=%v err=%v", ok, err)
		}
		var stored protocol.LogSourcesConfig
		if err := json.Unmarshal([]byte(raw), &stored); err != nil || stored.Revision != 1 {
			t.Fatalf("meta changed by build failure: revision=%d err=%v", stored.Revision, err)
		}
	})
}

func TestSourceManagerDefaultManagedSourceBuilder(t *testing.T) {
	var errCount atomic.Int32
	onError := func(err error) { errCount.Add(1) }

	literal, err := BuildManagedLogSource(sourceFile("/var/log/a.log", "docker-json"), onError)
	if err != nil {
		t.Fatalf("build literal: %v", err)
	}
	ft, ok := literal.(*source.FileTail)
	if !ok {
		t.Fatalf("literal source type = %T, want *source.FileTail", literal)
	}
	if ft.Path != "/var/log/a.log" || ft.FromBeginning || ft.Format != "docker-json" || ft.OnError == nil {
		t.Fatalf("literal source = %+v", ft)
	}
	ft.OnError(errors.New("x"))
	if errCount.Load() != 1 {
		t.Fatalf("onError calls = %d, want 1", errCount.Load())
	}

	glob, err := BuildManagedLogSource(
		sourceFile("/var/log/nginx/*.log", "", "/var/log/nginx/error.log"),
		onError,
	)
	if err != nil {
		t.Fatalf("build glob: %v", err)
	}
	gt, ok := glob.(*source.GlobTail)
	if !ok {
		t.Fatalf("glob source type = %T, want *source.GlobTail", glob)
	}
	if gt.Pattern != "/var/log/nginx/*.log" || gt.FromBeginning || gt.Format != "auto" || !reflect.DeepEqual(gt.Exclude, []string{"/var/log/nginx/error.log"}) || gt.OnError == nil {
		t.Fatalf("glob source = %+v", gt)
	}

	journald, err := BuildManagedLogSource(sourceJournald("sshd.service"), onError)
	if err != nil {
		t.Fatalf("build journald: %v", err)
	}
	js, ok := journald.(*source.JournaldSource)
	if !ok {
		t.Fatalf("journald source type = %T, want *source.JournaldSource", journald)
	}
	if js.Unit != "sshd.service" || js.OnError == nil {
		t.Fatalf("journald source = %+v", js)
	}

	if _, err := BuildManagedLogSource(sourceFile("/tmp/outside.log", "raw"), onError); err == nil {
		t.Fatalf("build outside managed path succeeded")
	}
	if _, err := BuildManagedLogSource(protocol.LogSource{Type: "unknown", Path: "/var/log/a.log"}, onError); err == nil {
		t.Fatalf("build unknown source type succeeded")
	}
}
