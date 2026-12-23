package main

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

func TestSSEDecoderCRLFAndLimits(t *testing.T) {
	input := "event: response.output_item.added\r\n" +
		"data: {\"output_index\":0,\"item\":{\"type\":\"message\"}}\r\n\r\n" +
		"event: response.output_text.delta\r\n" +
		"data: {\"output_index\":0,\"delta\":\"hel\"}\r\n\r\n" +
		"event: response.output_text.delta\r\n" +
		"data: {\"output_index\":0,\"delta\":\"lo\"}\r\n\r\n" +
		"event: response.completed\r\n" +
		"data: {}\r\n\r\n" +
		"data: [DONE]\r\n\r\n"
	d := NewSSEDecoder(4096)
	var events []StreamEvent
	for _, chunk := range []string{input[:17], input[17:93], input[93:]} {
		ev, err := d.Feed([]byte(chunk), false)
		if err != nil {
			t.Fatal(err)
		}
		events = append(events, ev...)
	}
	ev, err := d.Feed(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	events = append(events, ev...)
	var text strings.Builder
	terminal := false
	for _, e := range events {
		if e.Type == "response.output_text.delta" {
			text.WriteString(e.Delta)
		}
		if e.Type == "response.completed" {
			terminal = true
		}
	}
	if text.String() != "hello" || !terminal {
		t.Fatalf("text=%q terminal=%v events=%+v", text.String(), terminal, events)
	}

	small := NewSSEDecoder(8)
	if _, err := small.Feed([]byte("data: 123456789\n\n"), false); err == nil {
		t.Fatal("expected frame limit error")
	}
	broken := NewSSEDecoder(4096)
	if _, err := broken.Feed([]byte("event: response.output_text.delta\ndata: {not-json}\n\n"), false); err == nil {
		t.Fatal("expected malformed event error")
	}
}

func TestCollectStreamRequiresTerminalAndBoundsOutput(t *testing.T) {
	complete := "event: response.output_item.added\n" +
		"data: {\"output_index\":0,\"item\":{\"type\":\"message\"}}\n\n" +
		"event: response.output_text.delta\n" +
		"data: {\"output_index\":0,\"delta\":\"hello\"}\n\n" +
		"event: response.completed\ndata: {}\n\ndata: [DONE]\n\n"
	result, err := CollectStream(context.Background(), io.NopCloser(strings.NewReader(complete)), 1024)
	if err != nil {
		t.Fatal(err)
	}
	if result.Text != "hello" || !result.Terminal {
		t.Fatalf("unexpected result: %+v", result)
	}

	truncated := strings.Split(complete, "event: response.completed")[0]
	if _, err := CollectStream(context.Background(), io.NopCloser(strings.NewReader(truncated)), 1024); err == nil {
		t.Fatal("expected missing terminal event to fail")
	}
	if _, err := CollectStream(context.Background(), io.NopCloser(strings.NewReader(complete)), 2); err == nil {
		t.Fatal("expected output limit to fail")
	}
}

func TestCollectStreamCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	reader, writer := io.Pipe()
	done := make(chan error, 1)
	go func() {
		_, err := CollectStream(ctx, reader, 1<<20)
		done <- err
	}()
	_, _ = writer.Write([]byte("event: response.output_text.delta\ndata: {\"delta\":\"x\"}\n\n"))
	cancel()
	_ = writer.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected cancellation error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stream did not cancel")
	}
}
