package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCurlTransportStdinPipeFailureCleansUp(t *testing.T) {
	bin, capture := writeNaturalExitCurl(t, "printf 'HTTP/1.1 200 OK\\r\\n\\r\\nok'\n")
	tempParent := t.TempDir()
	tp, err := NewCurlTransport(CurlConfig{Binary: bin, TempDir: tempParent})
	if err != nil {
		t.Fatal(err)
	}
	boom := errors.New("stdin pipe failure")
	tp.stdinPipe = func() (*os.File, *os.File, error) { return nil, nil, boom }
	body := &trackingReadCloser{Reader: strings.NewReader("payload")}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://outerface.venice.ai/api", body)
	if _, err := tp.RoundTrip(req); !errors.Is(err, boom) {
		t.Fatalf("RoundTrip error = %v, want stdin pipe failure", err)
	}
	if !body.closed {
		t.Error("request body must close when stdin pipe creation fails")
	}
	if entries, _ := os.ReadDir(tempParent); len(entries) != 0 {
		t.Errorf("private files leaked after stdin pipe failure: %v", entries)
	}
	if _, err := os.Stat(filepath.Join(capture, "argv")); err == nil {
		t.Error("curl must not run when stdin pipe creation fails")
	}
}
