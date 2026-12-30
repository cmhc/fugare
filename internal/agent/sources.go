package agent

import (
	"fmt"
	"log"

	"github.com/fugare/fugare/internal/pathmatch"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/source"
)

// BuildLogSource constructs the built-in runtime source for a validated
// file, glob or journald descriptor. It is the single construction point used
// by both local agent.json sources and center-managed sources.
func BuildLogSource(desc protocol.LogSource, fromBeginning bool, onError func(error)) (source.LogSource, error) {
	switch desc.Type {
	case protocol.LogSourceTypeFile:
		format, err := source.NormalizeFormat(desc.Format)
		if err != nil {
			return nil, err
		}
		if pathmatch.IsGlobPattern(desc.Path) {
			return &source.GlobTail{
				Pattern:       desc.Path,
				Exclude:       append([]string(nil), desc.Exclude...),
				FromBeginning: fromBeginning,
				Format:        format,
				OnError:       onError,
			}, nil
		}
		return &source.FileTail{
			Path:          desc.Path,
			FromBeginning: fromBeginning,
			Format:        format,
			OnError:       onError,
		}, nil
	case protocol.LogSourceTypeJournald:
		return &source.JournaldSource{
			Unit:    desc.Unit,
			OnError: onError,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported type %q", desc.Type)
	}
}

// BuildLocalSources builds the local runtime sources from the single descriptor
// list. The descriptor is retained alongside the built source so reporting,
// dryrun and nginx detection all read the same representation.
func BuildLocalSources(cfgs []SourceConfig) ([]LocalLogSource, error) {
	descriptors, err := BuildSourceDescriptors(cfgs)
	if err != nil {
		return nil, err
	}
	onError := func(err error) {
		log.Printf("agent source: %v", err)
	}
	local := make([]LocalLogSource, 0, len(descriptors))
	for i, desc := range descriptors {
		src, err := BuildLogSource(desc, cfgs[i].FromBeginning, onError)
		if err != nil {
			return nil, fmt.Errorf("source %d: %w", i, err)
		}
		local = append(local, LocalLogSource{Descriptor: desc, Source: src})
	}
	return local, nil
}

// BuildManagedLogSource constructs the built-in source for a managed file,
// glob or journald descriptor. Managed file sources always start at the end of
// existing files (FromBeginning=false) and pass through Exclude, Format and
// OnError.
func BuildManagedLogSource(desc protocol.LogSource, onError func(error)) (source.LogSource, error) {
	if err := desc.ValidateManaged(); err != nil {
		return nil, err
	}
	return BuildLogSource(desc, false, onError)
}
