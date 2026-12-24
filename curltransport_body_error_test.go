package main

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

var errCurlBodyFixInjected = errors.New("injected request body read failure")

// curlBodyFixErrorReader returns data and an error in separate reads. This
// exercises the real partial-request case rather than only an immediate error.
type curlBodyFixErrorReader struct {
	mu   sync.Mutex
	sent bool
}

func (b *curlBodyFixErrorReader) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.sent {
		b.sent = true
		return copy(p, []byte("partial-body")), nil
	}
	return 0, errCurlBodyFixInjected
}

func (b *curlBodyFixErrorReader) Close() error { return nil }

type curlBodyFixCloseErrorBody struct {
	started chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func (b *curlBodyFixCloseErrorBody) Read([]byte) (int, error) {
	b.once.Do(func() { close(b.started) })
	<-b.closed
	return 0, errors.New("read error induced by transport Close")
}

func (b *curlBodyFixCloseErrorBody) Close() error {
	close(b.closed)
	return nil
}

func curlBodyFixReadResponse(t *testing.T, resp *http.Response) (string, error) {
	t.Helper()
	data, readErr := io.ReadAll(resp.Body)
	closeErr := resp.Body.Close()
	if closeErr != nil {
		t.Fatalf("response Close: %v", closeErr)
	}
	return string(data), readErr
}

type curlBodyFixReaderFunc func([]byte) (int, error)

func (f curlBodyFixReaderFunc) Read(p []byte) (int, error) { return f(p) }

type curlBodyFixWriterFunc func([]byte) (int, error)

func (f curlBodyFixWriterFunc) Write(p []byte) (int, error) { return f(p) }

func TestCurlRequestBodyReaderRecordsOnlyReadErrors(t *testing.T) {
	t.Run("read error", func(t *testing.T) {
		errCh := make(chan error, 1)
		body := curlRequestBodyReader{reader: curlBodyFixReaderFunc(func([]byte) (int, error) {
			return 0, errCurlBodyFixInjected
		}), errCh: errCh}
		_, copyErr := io.Copy(io.Discard, body)
		recordedErr := <-errCh
		if !errors.Is(copyErr, errCurlBodyFixInjected) || !errors.Is(recordedErr, errCurlBodyFixInjected) {
			t.Fatalf("copy error = %v, recorded error = %v", copyErr, recordedErr)
		}
	})
	t.Run("write error", func(t *testing.T) {
		writeErr := errors.New("stdin closed after early response")
		errCh := make(chan error, 1)
		body := curlRequestBodyReader{reader: strings.NewReader("payload"), errCh: errCh}
		_, copyErr := io.Copy(curlBodyFixWriterFunc(func([]byte) (int, error) {
			return 0, writeErr
		}), body)
		if !errors.Is(copyErr, writeErr) {
			t.Fatalf("copy error = %v, want stdin write error", copyErr)
		}
		select {
		case err := <-errCh:
			t.Fatalf("stdin write error misclassified as request-body read error: %v", err)
		default:
		}
	})
	t.Run("EOF", func(t *testing.T) {
		errCh := make(chan error, 1)
		body := curlRequestBodyReader{reader: strings.NewReader("payload"), errCh: errCh}
		if _, err := io.Copy(io.Discard, body); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-errCh:
			t.Fatalf("EOF recorded as request-body failure: %v", err)
		default:
		}
	})
	t.Run("wrapped EOF", func(t *testing.T) {
		wrappedEOF := fmt.Errorf("wrapped: %w", io.EOF)
		errCh := make(chan error, 1)
		body := curlRequestBodyReader{reader: curlBodyFixReaderFunc(func([]byte) (int, error) {
			return 0, wrappedEOF
		}), errCh: errCh}
		_, copyErr := io.Copy(io.Discard, body)
		recordedErr := <-errCh
		if !errors.Is(copyErr, wrappedEOF) || !errors.Is(recordedErr, wrappedEOF) {
			t.Fatalf("wrapped EOF copy error = %v, recorded error = %v", copyErr, recordedErr)
		}
	})
	t.Run("file destination cannot bypass reader", func(t *testing.T) {
		f, err := os.CreateTemp(t.TempDir(), "stdin")
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		errCh := make(chan error, 1)
		body := curlRequestBodyReader{reader: curlBodyFixReaderFunc(func([]byte) (int, error) {
			return 0, errCurlBodyFixInjected
		}), errCh: errCh}
		_, copyErr := io.Copy(curlStdinWriter{Writer: f}, body)
		recordedErr := <-errCh
		if !errors.Is(copyErr, errCurlBodyFixInjected) || !errors.Is(recordedErr, errCurlBodyFixInjected) {
			t.Fatalf("file copy error = %v, recorded error = %v", copyErr, recordedErr)
		}
	})
	t.Run("data then read error", func(t *testing.T) {
		var reads int
		errCh := make(chan error, 1)
		body := curlRequestBodyReader{reader: curlBodyFixReaderFunc(func(p []byte) (int, error) {
			reads++
			if reads == 1 {
				return copy(p, "partial"), nil
			}
			return 0, errCurlBodyFixInjected
		}), errCh: errCh}
		_, copyErr := io.Copy(io.Discard, body)
		recordedErr := <-errCh
		if !errors.Is(copyErr, errCurlBodyFixInjected) || !errors.Is(recordedErr, errCurlBodyFixInjected) {
			t.Fatalf("partial-body copy error = %v, recorded error = %v", copyErr, recordedErr)
		}
	})
}

func TestCurlTransportRequestBodyReadErrorBeforeResponseHead(t *testing.T) {
	bin, _ := writeNaturalExitCurl(t, "cat >/dev/null\nprintf 'HTTP/1.1 200 OK\\r\\n\\r\\nok'\nexit 0\n")
	tp, err := NewCurlTransport(CurlConfig{Binary: bin, WaitDelay: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	body := &curlBodyFixErrorReader{}
	req, _ := http.NewRequest(http.MethodPost, "https://outerface.venice.ai/api", body)
	resp, roundTripErr := tp.RoundTrip(req)
	if roundTripErr == nil {
		_, readErr := curlBodyFixReadResponse(t, resp)
		if !errors.Is(readErr, errCurlBodyFixInjected) {
			t.Fatalf("request-body read error was discarded: response read error = %v", readErr)
		}
		return
	}
	if !errors.Is(roundTripErr, errCurlBodyFixInjected) {
		t.Fatalf("RoundTrip error = %v, want injected request-body error", roundTripErr)
	}
}

func TestCurlTransportRequestBodyReadErrorAfterResponseHead(t *testing.T) {
	bin, _ := writeNaturalExitCurl(t, "printf 'HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\n\\r\\nok'\nsleep 0.1\nexit 0\n")
	tp, err := NewCurlTransport(CurlConfig{Binary: bin, WaitDelay: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	body := &curlBodyFixErrorReader{}
	req, _ := http.NewRequest(http.MethodPost, "https://outerface.venice.ai/api", body)
	resp, roundTripErr := tp.RoundTrip(req)
	if roundTripErr != nil {
		if !errors.Is(roundTripErr, errCurlBodyFixInjected) {
			t.Fatalf("RoundTrip error = %v, want injected request-body error", roundTripErr)
		}
		return
	}
	data, readErr := curlBodyFixReadResponse(t, resp)
	if data != "ok" {
		t.Fatalf("response body = %q, want ok", data)
	}
	if !errors.Is(readErr, errCurlBodyFixInjected) {
		t.Fatalf("request-body read error was discarded: response read error = %v", readErr)
	}
}

func TestCurlTransportCloseInducedBodyErrorDoesNotReplaceNaturalExit(t *testing.T) {
	bin, _ := writeNaturalExitCurl(t, "printf 'HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\n\\r\\nok'\nexit 0\n")
	tp, err := NewCurlTransport(CurlConfig{Binary: bin, WaitDelay: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	body := &curlBodyFixCloseErrorBody{started: make(chan struct{}), closed: make(chan struct{})}
	req, _ := http.NewRequest(http.MethodPost, "https://outerface.venice.ai/api", body)
	resp, err := tp.RoundTrip(req)
	if err != nil {
		t.Fatalf("natural exit with blocked body: %v", err)
	}
	select {
	case <-body.started:
	case <-time.After(time.Second):
		t.Fatal("request-body copy did not start")
	}
	data, readErr := curlBodyFixReadResponse(t, resp)
	if data != "ok" || readErr != nil {
		t.Fatalf("Close-induced body error replaced natural exit: body=%q readErr=%v", data, readErr)
	}
}

func TestCurlTransportEarlyFinalResponseIsNotRequestBodyReadError(t *testing.T) {
	bin, _ := writeNaturalExitCurl(t, "dd bs=1 count=1 of=/dev/null 2>/dev/null\nprintf 'HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\n\\r\\nok'\nexit 0\n")
	tp, err := NewCurlTransport(CurlConfig{Binary: bin, WaitDelay: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, "https://outerface.venice.ai/api", strings.NewReader(strings.Repeat("x", 1<<20)))
	resp, err := tp.RoundTrip(req)
	if err != nil {
		t.Fatalf("valid early final response rejected: %v", err)
	}
	data, readErr := curlBodyFixReadResponse(t, resp)
	if data != "ok" || readErr != nil {
		t.Fatalf("early final response = %q, %v; want ok, nil", data, readErr)
	}
}

func TestCurlTransportRealCurlRequestBodyReadError(t *testing.T) {
	curlPath, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("curl unavailable")
	}
	received := make(chan string, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		received <- string(data)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "accepted")
	}))
	defer server.Close()
	ca := t.TempDir() + "/ca.pem"
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(ca, cert, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CURL_CA_BUNDLE", ca)
	u, _ := url.Parse(server.URL)
	tp, err := NewCurlTransport(CurlConfig{Binary: curlPath, AllowedHosts: []string{u.Hostname()}, WaitDelay: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/upload", &curlBodyFixErrorReader{})
	resp, roundTripErr := tp.RoundTrip(req)
	if roundTripErr == nil {
		_, readErr := curlBodyFixReadResponse(t, resp)
		if !errors.Is(readErr, errCurlBodyFixInjected) {
			t.Fatalf("real curl discarded request-body error: response read error = %v", readErr)
		}
	} else if !errors.Is(roundTripErr, errCurlBodyFixInjected) {
		t.Fatalf("real curl RoundTrip error = %v, want injected request-body error", roundTripErr)
	}
	select {
	case got := <-received:
		if got != "partial-body" {
			t.Fatalf("loopback server received %q, want partial-body", got)
		}
	case <-time.After(time.Second):
		t.Fatal("loopback server did not receive the partial request")
	}
}
