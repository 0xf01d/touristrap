package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

type StreamEvent struct {
	Type        string          `json:"type"`
	OutputIndex int             `json:"output_index"`
	Delta       string          `json:"delta"`
	Item        json.RawMessage `json:"item"`
	Response    json.RawMessage `json:"response"`
	Message     string          `json:"message"`
}

type SSEDecoder struct {
	buffer   []byte
	event    string
	data     []string
	maxFrame int
}

func NewSSEDecoder(maxFrame int) *SSEDecoder {
	if maxFrame <= 0 {
		maxFrame = 64 << 10
	}
	return &SSEDecoder{maxFrame: maxFrame}
}

func (d *SSEDecoder) Feed(chunk []byte, done bool) ([]StreamEvent, error) {
	d.buffer = append(d.buffer, chunk...)
	if len(d.buffer) > d.maxFrame {
		return nil, errors.New("SSE frame exceeds limit")
	}
	var events []StreamEvent
	for {
		idx := bytes.IndexAny(d.buffer, "\r\n")
		if idx < 0 {
			break
		}
		// A trailing CR may be half of a CRLF split across reads.
		if d.buffer[idx] == '\r' && idx == len(d.buffer)-1 && !done {
			break
		}
		line := string(d.buffer[:idx])
		advance := idx + 1
		if d.buffer[idx] == '\r' && advance < len(d.buffer) && d.buffer[advance] == '\n' {
			advance++
		}
		d.buffer = d.buffer[advance:]
		event, emit, err := d.consumeLine(line)
		if err != nil {
			return nil, err
		}
		if emit {
			events = append(events, event)
		}
	}
	if done && len(d.buffer) > 0 {
		// Consume the unterminated final field, then dispatch the accumulated
		// event with the same blank-line flush used for terminated input.
		line := string(d.buffer)
		d.buffer = nil
		// The final field can itself fail (for example, accumulated data exceeds
		// the configured limit), so its error must not be discarded.
		if _, _, err := d.consumeLine(line); err != nil {
			return nil, err
		}
		event, emit, err := d.consumeLine("")
		if err != nil {
			return nil, err
		}
		if emit {
			events = append(events, event)
		}
	}
	return events, nil
}

func (d *SSEDecoder) consumeLine(line string) (StreamEvent, bool, error) {
	if line == "" {
		if len(d.data) == 0 {
			d.event = ""
			return StreamEvent{}, false, nil
		}
		raw := strings.Join(d.data, "\n")
		d.data = nil
		typ := d.event
		d.event = ""
		if raw == "[DONE]" {
			return StreamEvent{Type: "done"}, true, nil
		}
		var event StreamEvent
		if err := json.Unmarshal([]byte(raw), &event); err != nil {
			return StreamEvent{}, false, fmt.Errorf("malformed SSE data: %w", err)
		}
		if typ != "" {
			event.Type = typ
		}
		if event.Type == "" {
			return StreamEvent{}, false, errors.New("SSE event has no type")
		}
		return event, true, nil
	}
	if strings.HasPrefix(line, ":") {
		return StreamEvent{}, false, nil
	}
	field, value, found := strings.Cut(line, ":")
	if !found {
		field, value = line, ""
	}
	value = strings.TrimPrefix(value, " ")
	switch field {
	case "event":
		d.event = value
	case "data":
		d.data = append(d.data, value)
		if len(strings.Join(d.data, "\n")) > d.maxFrame {
			return StreamEvent{}, false, errors.New("SSE data exceeds limit")
		}
	}
	return StreamEvent{}, false, nil
}

type StreamResult struct {
	Text        string
	Reasoning   string
	Terminal    bool
	Done        bool
	ServedModel string
}

func CollectStream(ctx context.Context, body io.ReadCloser, maxBytes int64) (StreamResult, error) {
	defer body.Close()
	var result StreamResult
	if maxBytes <= 0 {
		maxBytes = defaultMaxUpstream
	}
	limited := io.LimitReader(body, maxBytes+1)
	reader := bufio.NewReader(limited)
	decoder := NewSSEDecoder(64 << 10)
	itemTypes := make(map[int]string)
	total := int64(0)
	readChunk := make(chan struct {
		data []byte
		err  error
	}, 1)
	go func() {
		buf := make([]byte, 32<<10)
		n, err := reader.Read(buf)
		readChunk <- struct {
			data []byte
			err  error
		}{buf[:n], err}
	}()
	for {
		var chunk []byte
		var err error
		select {
		case <-ctx.Done():
			return result, ctx.Err()
		case got := <-readChunk:
			chunk, err = got.data, got.err
			if err == nil && len(chunk) > 0 {
				go func() {
					buf := make([]byte, 32<<10)
					n, readErr := reader.Read(buf)
					readChunk <- struct {
						data []byte
						err  error
					}{buf[:n], readErr}
				}()
			}
		}
		total += int64(len(chunk))
		if total > maxBytes {
			return result, errors.New("upstream response exceeds limit")
		}
		events, feedErr := decoder.Feed(chunk, err == io.EOF)
		if feedErr != nil {
			return result, feedErr
		}
		for _, event := range events {
			if err := applyStreamEvent(&result, itemTypes, event); err != nil {
				return result, err
			}
		}
		if err != nil {
			if err != io.EOF {
				return result, err
			}
			if !result.Terminal {
				return result, errors.New("upstream stream ended before response.completed")
			}
			return result, nil
		}
		if len(chunk) == 0 {
			return result, io.ErrNoProgress
		}
	}
}

func applyStreamEvent(result *StreamResult, itemTypes map[int]string, event StreamEvent) error {
	switch event.Type {
	case "error", "response.failed", "response.incomplete":
		return fmt.Errorf("upstream generation failed: %s", event.Message)
	case "response.output_item.added":
		var item struct {
			Type    string `json:"type"`
			ModelID string `json:"model_id"`
		}
		if err := json.Unmarshal(event.Item, &item); err != nil {
			return err
		}
		itemTypes[event.OutputIndex] = item.Type
	case "response.output_item.done":
		var item struct {
			Type    string `json:"type"`
			ModelID string `json:"model_id"`
		}
		if err := json.Unmarshal(event.Item, &item); err != nil {
			return err
		}
		if item.Type == "message" && item.ModelID != "" {
			result.ServedModel = item.ModelID
		}
	case "response.output_text.delta":
		if itemTypes[event.OutputIndex] == "reasoning" {
			result.Reasoning += event.Delta
		} else {
			result.Text += event.Delta
		}
	case "response.reasoning_text.delta", "response.reasoning_summary_text.delta":
		result.Reasoning += event.Delta
	case "response.completed":
		result.Terminal = true
	case "done":
		result.Done = true
	}
	return nil
}
