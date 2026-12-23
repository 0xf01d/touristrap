package main

import (
	cryptorand "crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

const randomFailureHelper = "GO_TEST_RANDOM_FAILURE_HELPER"

// TestRandomKeyReturnsSourceErrors verifies that an entropy-source failure is
// returned to the caller instead of terminating the whole proxy. On Go 1.27,
// crypto/rand.Read calls runtime.fatal before returning its error, so the old
// implementation fails this test by crashing the helper process.
func TestRandomKeyReturnsSourceErrors(t *testing.T) {
	if os.Getenv(randomFailureHelper) == "1" {
		cryptorand.Reader = errorReader{err: errors.New("injected entropy failure")}
		key, err := randomKey()
		if err == nil || !strings.Contains(err.Error(), "injected entropy failure") {
			os.Exit(90)
		}
		if key != "" {
			os.Exit(91)
		}
		os.Exit(0)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestRandomKeyReturnsSourceErrors$")
	cmd.Env = append(os.Environ(), randomFailureHelper+"=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("randomKey crashed instead of returning the source error: %v\n%s", err, output)
	}
}

func TestRandomKeySuccess(t *testing.T) {
	first, err := randomKey()
	if err != nil {
		t.Fatal(err)
	}
	second, err := randomKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 64 || len(second) != 64 {
		t.Fatalf("key lengths = %d and %d, want 64 hex characters", len(first), len(second))
	}
	if _, err := hex.DecodeString(first); err != nil {
		t.Fatalf("key is not hexadecimal: %v", err)
	}
	if first == second {
		t.Fatal("two random keys were identical")
	}
}
