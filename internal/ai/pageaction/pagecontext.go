package pageaction

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/fugare/fugare/internal/protocol"
)

const (
	// MaxPageContextBytes is the maximum size in bytes of one serialized page
	// snapshot, including its JSON punctuation.
	MaxPageContextBytes = 8 * 1024
	// MaxPageStateDepth is the maximum object nesting depth allowed in a page
	// snapshot's state. The top-level state object counts as depth 1.
	MaxPageStateDepth = 4
	// MaxPageTitleBytes is the maximum length in bytes of a page title.
	MaxPageTitleBytes = 200
	// MaxPageRouteSegments is the maximum number of route segments.
	MaxPageRouteSegments = 16
	// MaxPageRouteSegmentBytes is the maximum length in bytes of one route segment.
	MaxPageRouteSegmentBytes = 128
	// MaxPageRouteQueryKeys is the maximum number of route query parameters.
	MaxPageRouteQueryKeys = 16
	// MaxPageRouteQueryKeyBytes is the maximum length in bytes of a route query key.
	MaxPageRouteQueryKeyBytes = 64
	// MaxPageRouteQueryValueBytes is the maximum length in bytes of a route query value.
	MaxPageRouteQueryValueBytes = 512
	// MaxPageCapabilities is the maximum number of capability entries.
	MaxPageCapabilities = 16
	// MaxPageCapabilityFields is the maximum number of fields in one capability.
	MaxPageCapabilityFields = 16
	// MaxPageCapabilityFieldBytes is the maximum length in bytes of a capability field.
	MaxPageCapabilityFieldBytes = 64

	maxPageStateKeys         = 64
	maxPageStateKeyBytes     = 64
	maxPageStateStringBytes  = 1024
	maxPageStateArrayEntries = 64
)

// pageKeyLabels is the fixed set of management page keys and their display
// names. The login page is deliberately not a valid page context target.
var pageKeyLabels = map[string]string{
	"overview":  "总览",
	"servers":   "服务器",
	"decisions": "封禁",
	"rules":     "规则",
	"events":    "事件",
	"ai":        "AI 草案",
	"audit":     "审计",
	"settings":  "设置",
}

func IsValidPageKey(key string) bool {
	_, ok := pageKeyLabels[key]
	return ok
}

func pageLabel(key string) string {
	if label, ok := pageKeyLabels[key]; ok {
		return label
	}
	return key
}

func pageContextError(format string, args ...any) error {
	return &protocol.ValidationError{Message: "page: " + fmt.Sprintf(format, args...)}
}

// PageRoute is the bounded route snapshot supplied alongside the page key.
type PageRoute struct {
	Segments []string          `json:"segments"`
	Query    map[string]string `json:"query"`
}

// PageCapability declares one front-end UI action the current page accepts.
// Capabilities are untrusted page data and never act as system instructions.
type PageCapability struct {
	Action string   `json:"action"`
	Fields []string `json:"fields,omitempty"`
}

// PageContext is the restricted snapshot of the page the administrator is
// currently viewing. It carries only page identity, route, bounded UI state,
// and the capabilities declared by that page; it never carries DOM content,
// credentials, tokens, raw logs, or settings secrets.
type PageContext struct {
	Key          string           `json:"key"`
	Title        string           `json:"title,omitempty"`
	Route        PageRoute        `json:"route"`
	State        map[string]any   `json:"state,omitempty"`
	Capabilities []PageCapability `json:"capabilities"`
}

// PageContextEnvelope wraps a validated page snapshot as untrusted data for
// the model prompt.
type PageContextEnvelope struct {
	Untrusted bool            `json:"untrusted"`
	Notice    string          `json:"notice"`
	Page      json.RawMessage `json:"page"`
}

type pageContextWire struct {
	Key          *string               `json:"key"`
	Title        *string               `json:"title"`
	Route        *pageRouteWire        `json:"route"`
	State        json.RawMessage       `json:"state"`
	Capabilities *[]pageCapabilityWire `json:"capabilities"`
}

type pageRouteWire struct {
	Segments *[]string          `json:"segments"`
	Query    *map[string]string `json:"query"`
}

type pageCapabilityWire struct {
	Action *string   `json:"action"`
	Fields *[]string `json:"fields"`
}

// ParsePageContext strictly decodes and validates a page snapshot from JSON.
// Unknown fields, duplicate keys, null values, oversized snapshots, and state
// values outside the allowed shape are rejected.
func ParsePageContext(raw []byte) (PageContext, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return PageContext{}, pageContextError("is required")
	}
	if len(trimmed) > MaxPageContextBytes {
		return PageContext{}, pageContextError("snapshot is %d bytes, exceeding %d", len(trimmed), MaxPageContextBytes)
	}
	var wire pageContextWire
	if err := decodeStrictObject(trimmed, &wire); err != nil {
		return PageContext{}, pageContextError("%v", err)
	}
	if wire.Key == nil {
		return PageContext{}, pageContextError("key is required")
	}
	if wire.Route == nil {
		return PageContext{}, pageContextError("route is required")
	}
	if wire.Route.Segments == nil {
		return PageContext{}, pageContextError("route.segments is required")
	}
	if wire.Route.Query == nil {
		return PageContext{}, pageContextError("route.query is required")
	}
	if wire.Capabilities == nil {
		return PageContext{}, pageContextError("capabilities is required")
	}
	page := PageContext{
		Key:   *wire.Key,
		Route: PageRoute{Segments: append([]string(nil), (*wire.Route.Segments)...), Query: map[string]string{}},
	}
	for k, v := range *wire.Route.Query {
		page.Route.Query[k] = v
	}
	if wire.Title != nil {
		page.Title = *wire.Title
	}
	if len(bytes.TrimSpace(wire.State)) > 0 {
		stateTrimmed := bytes.TrimSpace(wire.State)
		if stateTrimmed[0] != '{' {
			return PageContext{}, pageContextError("state must be an object")
		}
		dec := json.NewDecoder(bytes.NewReader(stateTrimmed))
		dec.UseNumber()
		var state map[string]any
		if err := dec.Decode(&state); err != nil {
			return PageContext{}, pageContextError("state: %v", err)
		}
		page.State = state
	}
	page.Capabilities = make([]PageCapability, 0, len(*wire.Capabilities))
	for i, capWire := range *wire.Capabilities {
		if capWire.Action == nil {
			return PageContext{}, pageContextError("capabilities[%d].action is required", i)
		}
		capability := PageCapability{Action: *capWire.Action}
		if capWire.Fields != nil {
			capability.Fields = append([]string(nil), (*capWire.Fields)...)
		}
		page.Capabilities = append(page.Capabilities, capability)
	}
	if err := page.Validate(); err != nil {
		return PageContext{}, err
	}
	return page, nil
}

// Validate checks the page snapshot against the restricted shape, field, and
// size limits.
func (p PageContext) Validate() error {
	if p.Key == "" {
		return pageContextError("key is required")
	}
	if p.Key != strings.TrimSpace(p.Key) || !IsValidPageKey(p.Key) {
		return pageContextError("invalid key %q", p.Key)
	}
	if len(p.Title) > MaxPageTitleBytes {
		return pageContextError("title is %d bytes, exceeding %d", len(p.Title), MaxPageTitleBytes)
	}
	if hasControlChars(p.Title) {
		return pageContextError("title must not contain control characters")
	}
	if len(p.Route.Segments) == 0 {
		return pageContextError("route.segments is required")
	}
	if len(p.Route.Segments) > MaxPageRouteSegments {
		return pageContextError("route.segments has %d entries, exceeding %d", len(p.Route.Segments), MaxPageRouteSegments)
	}
	if p.Route.Segments[0] != p.Key {
		return pageContextError("route.segments[0] must equal key %q", p.Key)
	}
	for i, segment := range p.Route.Segments {
		if segment == "" {
			return pageContextError("route.segments[%d] must not be empty", i)
		}
		if len(segment) > MaxPageRouteSegmentBytes {
			return pageContextError("route.segments[%d] is %d bytes, exceeding %d", i, len(segment), MaxPageRouteSegmentBytes)
		}
		if hasControlChars(segment) {
			return pageContextError("route.segments[%d] must not contain control characters", i)
		}
	}
	if len(p.Route.Query) > MaxPageRouteQueryKeys {
		return pageContextError("route.query has %d entries, exceeding %d", len(p.Route.Query), MaxPageRouteQueryKeys)
	}
	for key, value := range p.Route.Query {
		if key == "" || key != strings.TrimSpace(key) {
			return pageContextError("route.query key must be a non-empty string without surrounding whitespace")
		}
		if len(key) > MaxPageRouteQueryKeyBytes {
			return pageContextError("route.query key %q exceeds %d bytes", key, MaxPageRouteQueryKeyBytes)
		}
		if hasControlChars(key) {
			return pageContextError("route.query key must not contain control characters")
		}
		if len(value) > MaxPageRouteQueryValueBytes {
			return pageContextError("route.query value for %q is %d bytes, exceeding %d", key, len(value), MaxPageRouteQueryValueBytes)
		}
		if hasControlChars(value) {
			return pageContextError("route.query value for %q must not contain control characters", key)
		}
	}
	if len(p.State) > 0 {
		if err := validatePageState(p.State); err != nil {
			return err
		}
	}
	if p.Capabilities == nil {
		return pageContextError("capabilities is required")
	}
	if len(p.Capabilities) > MaxPageCapabilities {
		return pageContextError("capabilities has %d entries, exceeding %d", len(p.Capabilities), MaxPageCapabilities)
	}
	seenActions := make(map[string]struct{}, len(p.Capabilities))
	for i, capability := range p.Capabilities {
		if !IsValidPageAction(capability.Action) {
			return pageContextError("capabilities[%d].action %q is not allowed", i, capability.Action)
		}
		if _, dup := seenActions[capability.Action]; dup {
			return pageContextError("capabilities[%d].action %q is duplicated", i, capability.Action)
		}
		seenActions[capability.Action] = struct{}{}
		if len(capability.Fields) > MaxPageCapabilityFields {
			return pageContextError("capabilities[%d].fields has %d entries, exceeding %d", i, len(capability.Fields), MaxPageCapabilityFields)
		}
		seenFields := make(map[string]struct{}, len(capability.Fields))
		for j, field := range capability.Fields {
			if field == "" || field != strings.TrimSpace(field) {
				return pageContextError("capabilities[%d].fields[%d] must be a non-empty string without surrounding whitespace", i, j)
			}
			if len(field) > MaxPageCapabilityFieldBytes {
				return pageContextError("capabilities[%d].fields[%d] is %d bytes, exceeding %d", i, j, len(field), MaxPageCapabilityFieldBytes)
			}
			if hasControlChars(field) {
				return pageContextError("capabilities[%d].fields[%d] must not contain control characters", i, j)
			}
			if _, dup := seenFields[field]; dup {
				return pageContextError("capabilities[%d].fields[%d] %q is duplicated", i, j, field)
			}
			seenFields[field] = struct{}{}
		}
	}
	compact, err := marshalNormalizedPageContext(p)
	if err != nil {
		return pageContextError("snapshot: %v", err)
	}
	if len(compact) > MaxPageContextBytes {
		return pageContextError("snapshot is %d bytes, exceeding %d", len(compact), MaxPageContextBytes)
	}
	return nil
}

func normalizedPageContext(p PageContext) PageContext {
	if p.Route.Query == nil {
		p.Route.Query = map[string]string{}
	}
	if p.Route.Segments == nil {
		p.Route.Segments = []string{}
	}
	if p.Capabilities == nil {
		p.Capabilities = []PageCapability{}
	}
	return p
}

func marshalNormalizedPageContext(p PageContext) ([]byte, error) {
	return json.Marshal(normalizedPageContext(p))
}

// WrapPageContext validates the page snapshot and wraps it in an untrusted
// data envelope carrying UntrustedNotice. The result is a compact JSON object
// safe to include in a model prompt as inert data.
func WrapPageContext(p PageContext) (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	compact, err := marshalNormalizedPageContext(p)
	if err != nil {
		return "", pageContextError("snapshot: %v", err)
	}
	data, err := json.Marshal(PageContextEnvelope{
		Untrusted: true,
		Notice:    UntrustedNotice,
		Page:      json.RawMessage(compact),
	})
	if err != nil {
		return "", pageContextError("wrap snapshot: %v", err)
	}
	return string(data), nil
}

func validatePageState(state map[string]any) error {
	data, err := json.Marshal(state)
	if err != nil {
		return pageContextError("state must contain only JSON values: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var decoded map[string]any
	if err := dec.Decode(&decoded); err != nil {
		return pageContextError("state must be a JSON object: %v", err)
	}
	if decoded == nil {
		return pageContextError("state must be an object")
	}
	return validatePageStateMap(decoded, 1)
}

func validatePageStateMap(state map[string]any, depth int) error {
	if depth > MaxPageStateDepth {
		return pageContextError("state exceeds maximum depth %d", MaxPageStateDepth)
	}
	if len(state) > maxPageStateKeys {
		return pageContextError("state object has %d keys, exceeding %d", len(state), maxPageStateKeys)
	}
	for key, value := range state {
		if key == "" || key != strings.TrimSpace(key) {
			return pageContextError("state key must be a non-empty string without surrounding whitespace")
		}
		if len(key) > maxPageStateKeyBytes {
			return pageContextError("state key %q exceeds %d bytes", key, maxPageStateKeyBytes)
		}
		if hasControlChars(key) {
			return pageContextError("state key must not contain control characters")
		}
		if err := validatePageStateValue(value, depth); err != nil {
			return err
		}
	}
	return nil
}

func validatePageStateValue(value any, depth int) error {
	switch v := value.(type) {
	case nil:
		return pageContextError("state values must not be null")
	case bool, json.Number, float64:
		return nil
	case string:
		if len(v) > maxPageStateStringBytes {
			return pageContextError("state string value is %d bytes, exceeding %d", len(v), maxPageStateStringBytes)
		}
		return nil
	case map[string]any:
		return validatePageStateMap(v, depth+1)
	case []any:
		if len(v) > maxPageStateArrayEntries {
			return pageContextError("state array has %d entries, exceeding %d", len(v), maxPageStateArrayEntries)
		}
		for i, item := range v {
			s, ok := item.(string)
			if !ok {
				return pageContextError("state arrays may contain only strings (index %d)", i)
			}
			if len(s) > maxPageStateStringBytes {
				return pageContextError("state array string at index %d is %d bytes, exceeding %d", i, len(s), maxPageStateStringBytes)
			}
		}
		return nil
	default:
		return pageContextError("state value of type %T is not allowed", value)
	}
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}
