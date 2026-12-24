package main

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// naturalExitBlockedBody models a request body whose Read cannot be interrupted
// by Close. The transport must not make response completion depend on it.
type naturalExitBlockedBody struct {
	started   chan struct{}
	closed    chan struct{}
	startOnce sync.Once
	closeOnce sync.Once
}

func newNaturalExitBlockedBody() *naturalExitBlockedBody {
	return &naturalExitBlockedBody{started: make(chan struct{}), closed: make(chan struct{})}
}

func (b *naturalExitBlockedBody) Read([]byte) (int, error) {
	b.startOnce.Do(func() { close(b.started) })
	select {}
}

func (b *naturalExitBlockedBody) Close() error {
	b.closeOnce.Do(func() { close(b.closed) })
	return nil
}

func writeNaturalExitCurl(t *testing.T, tail string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	capture := filepath.Join(dir, "capture")
	if err := os.Mkdir(capture, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "fake-curl")
	script := "#!/bin/sh\nset -e\nCAP='" + capture + "'\n" + curlCapturePrelude + tail
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return bin, capture
}

func waitNaturalExitSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

type naturalExitReadResult struct {
	data string
	err  error
}

func TestCurlTransportNaturalExitBlockedRequestBodyReadAndClose(t *testing.T) {
	bin, _ := writeNaturalExitCurl(t, "printf 'HTTP/1.1 200 OK\\r\\n\\r\\nbody'\nexit 0\n")
	tp, err := NewCurlTransport(CurlConfig{Binary: bin, WaitDelay: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	body := newNaturalExitBlockedBody()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://outerface.venice.ai/api", body)
	resp, err := tp.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	waitNaturalExitSignal(t, body.started, "request body copy")

	readDone := make(chan naturalExitReadResult, 1)
	go func() {
		data, readErr := io.ReadAll(resp.Body)
		readDone <- naturalExitReadResult{data: string(data), err: readErr}
	}()
	select {
	case result := <-readDone:
		if result.err != nil {
			t.Fatalf("response read after natural exit: %v", result.err)
		}
		if result.data != "body" {
			t.Fatalf("response body = %q, want body", result.data)
		}
	case <-time.After(750 * time.Millisecond):
		t.Fatal("response read blocked on request body after natural curl exit")
	}

	closeDone := make(chan struct{})
	go func() {
		_ = resp.Body.Close()
		close(closeDone)
	}()
	select {
	case <-closeDone:
	case <-time.After(750 * time.Millisecond):
		t.Fatal("response Close blocked on request body after natural curl exit")
	}
	waitNaturalExitSignal(t, body.closed, "request body Close")
}

func TestCurlTransportNaturalExitBlockedRequestBodyClose(t *testing.T) {
	bin, _ := writeNaturalExitCurl(t, "printf 'HTTP/1.1 200 OK\\r\\n\\r\\nbody'\nexit 0\n")
	tp, err := NewCurlTransport(CurlConfig{Binary: bin, WaitDelay: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	body := newNaturalExitBlockedBody()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://outerface.venice.ai/api", body)
	resp, err := tp.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	waitNaturalExitSignal(t, body.started, "request body copy")
	closeDone := make(chan struct{})
	go func() {
		_ = resp.Body.Close()
		close(closeDone)
	}()
	select {
	case <-closeDone:
	case <-time.After(750 * time.Millisecond):
		t.Fatal("response Close blocked on request body after natural curl exit")
	}
	waitNaturalExitSignal(t, body.closed, "request body Close")
}

func TestCurlTransportNaturalExitBlockedRequestBodyNoResponseHead(t *testing.T) {
	bin, _ := writeNaturalExitCurl(t, "exit 0\n")
	tp, err := NewCurlTransport(CurlConfig{Binary: bin, WaitDelay: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	body := newNaturalExitBlockedBody()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://outerface.venice.ai/api", body)
	roundTripDone := make(chan error, 1)
	go func() {
		_, roundTripErr := tp.RoundTrip(req)
		roundTripDone <- roundTripErr
	}()
	waitNaturalExitSignal(t, body.started, "request body copy")
	select {
	case err := <-roundTripDone:
		if err == nil || !strings.Contains(err.Error(), "no response head") {
			t.Fatalf("RoundTrip error = %v, want no response head", err)
		}
	case <-time.After(750 * time.Millisecond):
		t.Fatal("RoundTrip without a response head blocked on request body")
	}
	waitNaturalExitSignal(t, body.closed, "request body Close")
}

func TestCurlTransportRequestBodyStreamsBeyondPipeBuffer(t *testing.T) {
	bin, capture := writeNaturalExitCurl(t, "cat > \"$CAP/stdin\"\nprintf 'HTTP/1.1 200 OK\\r\\n\\r\\nok'\n")
	tp, err := NewCurlTransport(CurlConfig{Binary: bin})
	if err != nil {
		t.Fatal(err)
	}
	payload := strings.Repeat("request-body-", 128*1024)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://outerface.venice.ai/api", strings.NewReader(payload))
	resp, err := tp.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if string(data) != "ok" {
		t.Fatalf("response body = %q, want ok", data)
	}
	if got := readTestFile(t, filepath.Join(capture, "stdin")); got != payload {
		t.Fatalf("streamed stdin length = %d, want %d", len(got), len(payload))
	}
}

func TestCurlTransportBlockedRequestBodyCancellationAndClose(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cancel bool
	}{
		{name: "cancellation"},
		{name: "response close", cancel: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin, capture := writeNaturalExitCurl(t, "echo $$ > \"$CAP/pid\"\nprintf 'HTTP/1.1 200 OK\\r\\n\\r\\n'\nsleep 30\n")
			tp, err := NewCurlTransport(CurlConfig{Binary: bin, WaitDelay: 50 * time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			body := newNaturalExitBlockedBody()
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://outerface.venice.ai/api", body)
			resp, err := tp.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			waitNaturalExitSignal(t, body.started, "request body copy")
			pid, err := strconv.Atoi(strings.TrimSpace(readTestFile(t, filepath.Join(capture, "pid"))))
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				if tc.cancel {
					_ = resp.Body.Close()
				} else {
					cancel()
					_, _ = io.ReadAll(resp.Body)
					_ = resp.Body.Close()
				}
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(750 * time.Millisecond):
				t.Fatal("cancellation/Close blocked on request body")
			}
			waitForPidExit(t, pid, "curl after blocked request body cleanup")
			waitNaturalExitSignal(t, body.closed, "request body Close")
		})
	}
}
