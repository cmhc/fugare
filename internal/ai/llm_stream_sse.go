package ai

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"time"
)

type streamChunk struct {
	Choices []struct {
		Delta struct {
			Content json.RawMessage `json:"content"`
		} `json:"delta"`
		FinishReason *string `json:"finish_reason"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
		Code    any    `json:"code"`
	} `json:"error"`
}

// streamEvent is one decoded SSE data payload: either the end marker or a
// text delta to append to the accumulated reply.
type streamEvent struct {
	delta string
	done  bool
}

// streamAccumulator collects streamed reply text and forwards deltas to the
// caller's callback.
type streamAccumulator struct {
	reply   strings.Builder
	onDelta func(string) error
}

func (c *Client) readStreamEvents(ctx context.Context, idleTimedOut *atomic.Bool, timeout time.Duration, reader io.Reader, onDelta func(string) error) (string, error) {
	scanner := newStreamScanner(reader)
	accumulator := &streamAccumulator{onDelta: onDelta}
	var dataLines []string
	done := false

	for scanner.Scan() {
		line := scanner.Text()
		if line != "" {
			dataLines = appendSSELine(dataLines, line)
			continue
		}
		var err error
		done, err = accumulator.consumeEvent(dataLines)
		dataLines = dataLines[:0]
		if err != nil {
			return accumulator.reply.String(), err
		}
		if done {
			break
		}
	}

	if done {
		if scanner.Err() != nil {
			return accumulator.reply.String(), streamFailure(ctx, idleTimedOut, "read stream", timeout, scanner.Err())
		}
	} else if err := scanner.Err(); err != nil {
		return accumulator.reply.String(), streamFailure(ctx, idleTimedOut, "read stream", timeout, err)
	} else {
		// Be tolerant of a final event whose trailing blank line is missing
		// before EOF, such as "data: [DONE]".
		var err error
		done, err = accumulator.consumeEvent(dataLines)
		if err != nil {
			return accumulator.reply.String(), err
		}
	}

	return accumulator.finish(done)
}

func newStreamScanner(reader io.Reader) *bufio.Scanner {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), maxLLMResponseBytes)
	return scanner
}

// appendSSELine records a data field line and ignores comments and other SSE
// fields (event, id, retry).
func appendSSELine(dataLines []string, line string) []string {
	if strings.HasPrefix(line, ":") {
		return dataLines
	}
	if strings.HasPrefix(line, "data:") {
		value := strings.TrimPrefix(line, "data:")
		if strings.HasPrefix(value, " ") {
			value = value[1:]
		}
		return append(dataLines, value)
	}
	return dataLines
}

func (a *streamAccumulator) consumeEvent(dataLines []string) (bool, error) {
	if len(dataLines) == 0 {
		return false, nil
	}
	data := strings.Join(dataLines, "\n")
	event, err := parseStreamEvent(data)
	if err != nil {
		return false, err
	}
	if event.done {
		return true, nil
	}
	if err := a.addDelta(event.delta); err != nil {
		return false, err
	}
	return false, nil
}

func parseStreamEvent(data string) (streamEvent, error) {
	trimmed := strings.TrimSpace(data)
	if trimmed == "" {
		return streamEvent{}, nil
	}
	if trimmed == "[DONE]" {
		return streamEvent{done: true}, nil
	}
	var chunk streamChunk
	if err := json.Unmarshal([]byte(data), &chunk); err != nil {
		return streamEvent{}, fmt.Errorf("%w: invalid stream chunk JSON: %v", ErrLLM, err)
	}
	if chunk.Error != nil {
		msg := strings.TrimSpace(chunk.Error.Message)
		if msg == "" {
			msg = strings.TrimSpace(chunk.Error.Type)
		}
		if msg == "" {
			msg = "unknown error"
		}
		return streamEvent{}, fmt.Errorf("%w: upstream error: %s", ErrLLM, msg)
	}
	if len(chunk.Choices) == 0 {
		return streamEvent{}, fmt.Errorf("%w: stream chunk has no choices", ErrLLM)
	}
	choice := chunk.Choices[0]
	if choice.FinishReason != nil {
		switch reason := strings.TrimSpace(*choice.FinishReason); reason {
		case "":
		case "stop":
		case "length":
			return streamEvent{}, fmt.Errorf("%w: reply truncated: finish_reason=length", ErrInvalidOutput)
		default:
			return streamEvent{}, fmt.Errorf("%w: unsupported finish_reason %q", ErrLLM, reason)
		}
	}
	delta, err := parseChatContent(choice.Delta.Content)
	if err != nil {
		return streamEvent{}, fmt.Errorf("%w: invalid stream delta: %v", ErrLLM, err)
	}
	return streamEvent{delta: delta}, nil
}

func (a *streamAccumulator) addDelta(delta string) error {
	if delta == "" {
		return nil
	}
	if a.reply.Len()+len(delta) > MaxReplyBytes {
		return fmt.Errorf("%w: reply exceeds %d bytes", ErrInvalidOutput, MaxReplyBytes)
	}
	a.reply.WriteString(delta)
	if a.onDelta != nil {
		return a.onDelta(delta)
	}
	return nil
}

func (a *streamAccumulator) finish(done bool) (string, error) {
	if !done {
		return a.reply.String(), fmt.Errorf("%w: stream ended before [DONE]", ErrLLM)
	}
	if strings.TrimSpace(a.reply.String()) == "" {
		return "", fmt.Errorf("%w: reply must not be empty", ErrInvalidOutput)
	}
	return a.reply.String(), nil
}
