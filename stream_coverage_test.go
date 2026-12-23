package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestStreamCoverageSSEDecoderFramingAndErrors(t *testing.T) {
	t.Run("default frame size", func(t *testing.T) {
		if got := NewSSEDecoder(0).maxFrame; got != 64<<10 {
			t.Fatalf("maxFrame = %d", got)
		}
		if got := NewSSEDecoder(-1).maxFrame; got != 64<<10 {
			t.Fatalf("maxFrame = %d", got)
		}
	})

	t.Run("split CRLF", func(t *testing.T) {
		d := NewSSEDecoder(1024)
		if events, err := d.Feed([]byte("data: {\"type\":\"custom\",\"delta\":\"x\"}\r"), false); err != nil || len(events) != 0 {
			t.Fatalf("events = %v, error = %v", events, err)
		}
		events, err := d.Feed([]byte("\n\n"), false)
		if err != nil || len(events) != 1 || events[0].Type != "custom" || events[0].Delta != "x" {
			t.Fatalf("events = %+v, error = %v", events, err)
		}
	})

	t.Run("comments multiline data fields and blank event reset", func(t *testing.T) {
		d := NewSSEDecoder(1024)
		input := ": comment\n" +
			"event: ignored\n\n" +
			"data: {\"type\":\"json_type\"}\n" +
			"data: \n\n"
		events, err := d.Feed([]byte(input), false)
		if err != nil || len(events) != 1 || events[0].Type != "json_type" {
			t.Fatalf("multiline events = %+v, error = %v", events, err)
		}

		d = NewSSEDecoder(1024)
		events, err = d.Feed([]byte("data: [DONE]\n\n"), false)
		if err != nil || len(events) != 1 || events[0].Type != "done" {
			t.Fatalf("done events = %+v, error = %v", events, err)
		}
	})

	t.Run("field without colon and unknown field", func(t *testing.T) {
		d := NewSSEDecoder(1024)
		events, err := d.Feed([]byte("unknown: value\nevent\n\n"), false)
		if err != nil || len(events) != 0 {
			t.Fatalf("events = %v, error = %v", events, err)
		}
	})

	t.Run("frame and accumulated data limits", func(t *testing.T) {
		if _, err := NewSSEDecoder(4).Feed([]byte("12345"), false); err == nil || err.Error() != "SSE frame exceeds limit" {
			t.Fatalf("frame error = %v", err)
		}
		d := NewSSEDecoder(128)
		if _, err := d.Feed([]byte("data: "+strings.Repeat("a", 20)+"\n"), false); err != nil {
			t.Fatal(err)
		}
		input := "data: " + strings.Repeat("x", 110) + "\n"
		if _, err := d.Feed([]byte(input), false); err == nil || err.Error() != "SSE data exceeds limit" {
			t.Fatalf("data error = %v", err)
		}
	})

	t.Run("malformed JSON and missing type", func(t *testing.T) {
		if _, err := NewSSEDecoder(1024).Feed([]byte("data: nope\n\n"), false); err == nil || !strings.Contains(err.Error(), "malformed SSE data") {
			t.Fatalf("malformed error = %v", err)
		}
		if _, err := NewSSEDecoder(1024).Feed([]byte("data: {}\n\n"), false); err == nil || err.Error() != "SSE event has no type" {
			t.Fatalf("missing type error = %v", err)
		}
	})
}

func TestStreamCoverageFeedFinalBufferError(t *testing.T) {
	t.Run("invalid accumulated data at EOF", func(t *testing.T) {
		d := NewSSEDecoder(1024)
		if _, err := d.Feed([]byte("data: nope\n"), false); err != nil {
			t.Fatal(err)
		}
		events, err := d.Feed([]byte(": final comment"), true)
		if err == nil || !strings.Contains(err.Error(), "malformed SSE data") || len(events) != 0 {
			t.Fatalf("events = %+v, error = %v, want final flush error", events, err)
		}
	})

	t.Run("prior and final data exceed limit", func(t *testing.T) {
		d := NewSSEDecoder(32)
		if _, err := d.Feed([]byte("data: 1234567890\n"), false); err != nil {
			t.Fatal(err)
		}
		// The final frame is exactly 32 bytes, but joining it to the prior ten
		// data bytes produces 37 bytes and must still be rejected.
		events, err := d.Feed([]byte("data: "+strings.Repeat("1", 26)), true)
		if err == nil || err.Error() != "SSE data exceeds limit" || len(events) != 0 {
			t.Fatalf("events = %+v, error = %v, want final data-limit error", events, err)
		}
	})
}

// Regression test for a confirmed bug: Feed consumes a final unterminated data
// line when done=true, but consumeLine cannot emit it without a blank line.
func TestStreamCoverageFeedEmitsFinalUnterminatedEvent(t *testing.T) {
	events, err := NewSSEDecoder(1024).Feed([]byte("data: [DONE]"), true)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Type != "done" {
		t.Fatalf("final events = %+v, want one done event", events)
	}
}

func TestStreamCoverageApplyStreamEventTypes(t *testing.T) {
	for _, typ := range []string{"error", "response.failed", "response.incomplete"} {
		t.Run(typ, func(t *testing.T) {
			var result StreamResult
			err := applyStreamEvent(&result, map[int]string{}, StreamEvent{Type: typ, Message: "failed"})
			if err == nil || err.Error() != "upstream generation failed: failed" {
				t.Fatalf("error = %v", err)
			}
		})
	}

	t.Run("item added and malformed item", func(t *testing.T) {
		var result StreamResult
		items := map[int]string{}
		event := StreamEvent{Type: "response.output_item.added", OutputIndex: 2, Item: json.RawMessage(`{"type":"reasoning"}`)}
		if err := applyStreamEvent(&result, items, event); err != nil || items[2] != "reasoning" {
			t.Fatalf("items = %v, error = %v", items, err)
		}
		event.Item = json.RawMessage(`not-json`)
		if err := applyStreamEvent(&result, items, event); err == nil {
			t.Fatal("expected malformed added item error")
		}
	})

	t.Run("item done model and malformed item", func(t *testing.T) {
		var result StreamResult
		items := map[int]string{}
		event := StreamEvent{Type: "response.output_item.done", Item: json.RawMessage(`{"type":"message","model_id":"served-model"}`)}
		if err := applyStreamEvent(&result, items, event); err != nil || result.ServedModel != "served-model" {
			t.Fatalf("result = %+v, error = %v", result, err)
		}
		event.Item = json.RawMessage(`{"type":"reasoning","model_id":"ignored"}`)
		if err := applyStreamEvent(&result, items, event); err != nil || result.ServedModel != "served-model" {
			t.Fatalf("result = %+v, error = %v", result, err)
		}
		event.Item = json.RawMessage(`not-json`)
		if err := applyStreamEvent(&result, items, event); err == nil {
			t.Fatal("expected malformed done item error")
		}
	})

	t.Run("text reasoning and terminal events", func(t *testing.T) {
		var result StreamResult
		items := map[int]string{0: "message", 1: "reasoning"}
		for _, event := range []StreamEvent{
			{Type: "response.output_text.delta", OutputIndex: 0, Delta: "answer"},
			{Type: "response.output_text.delta", OutputIndex: 1, Delta: " because"},
			{Type: "response.output_text.delta", OutputIndex: 2, Delta: "!"},
			{Type: "response.reasoning_text.delta", Delta: " thought"},
			{Type: "response.reasoning_summary_text.delta", Delta: " summary"},
			{Type: "response.completed"},
			{Type: "done"},
			{Type: "response.output_text.unknown", Delta: "ignored"},
		} {
			if err := applyStreamEvent(&result, items, event); err != nil {
				t.Fatal(err)
			}
		}
		if result.Text != "answer!" || result.Reasoning != " because thought summary" || !result.Terminal || !result.Done {
			t.Fatalf("result = %+v", result)
		}
	})
}

type coverageErrorReadCloser struct {
	data []byte
	err  error
	done bool
}

func (r *coverageErrorReadCloser) Read(p []byte) (int, error) {
	if r.done {
		return 0, r.err
	}
	r.done = true
	return copy(p, r.data), nil
}

func (r *coverageErrorReadCloser) Close() error { return nil }

type coverageZeroReadCloser struct{}

func (coverageZeroReadCloser) Read([]byte) (int, error) { return 0, nil }
func (coverageZeroReadCloser) Close() error             { return nil }

func TestStreamCoverageCollectStreamErrorsAndDefaults(t *testing.T) {
	t.Run("default byte limit", func(t *testing.T) {
		body := io.NopCloser(strings.NewReader("event: response.completed\ndata: {}\n\n"))
		result, err := CollectStream(context.Background(), body, 0)
		if err != nil || !result.Terminal {
			t.Fatalf("result = %+v, error = %v", result, err)
		}
	})

	t.Run("decoder error", func(t *testing.T) {
		body := io.NopCloser(strings.NewReader("data: nope\n\n"))
		if _, err := CollectStream(context.Background(), body, 1024); err == nil || !strings.Contains(err.Error(), "malformed SSE data") {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("event application error", func(t *testing.T) {
		body := io.NopCloser(strings.NewReader("event: response.failed\ndata: {\"message\":\"boom\"}\n\n"))
		if _, err := CollectStream(context.Background(), body, 1024); err == nil || !strings.Contains(err.Error(), "upstream generation failed: boom") {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("reader error", func(t *testing.T) {
		want := errors.New("read failed")
		body := &coverageErrorReadCloser{data: []byte("event: response.completed\ndata: {}\n\n"), err: want}
		if _, err := CollectStream(context.Background(), body, 1024); !errors.Is(err, want) {
			t.Fatalf("error = %v, want %v", err, want)
		}
	})

	t.Run("no progress", func(t *testing.T) {
		if _, err := CollectStream(context.Background(), coverageZeroReadCloser{}, 1024); !errors.Is(err, io.ErrNoProgress) {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("done without completed fails closed", func(t *testing.T) {
		body := io.NopCloser(strings.NewReader("data: [DONE]\n\n"))
		result, err := CollectStream(context.Background(), body, 1024)
		if err == nil || !strings.Contains(err.Error(), "response.completed") || !result.Done || result.Terminal {
			t.Fatalf("result = %+v, error = %v", result, err)
		}
	})
}
