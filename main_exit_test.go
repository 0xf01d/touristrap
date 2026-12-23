package main

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const mainHelperEnv = "GO_TEST_TOURISTRAP_MAIN_HELPER"

func TestMainExitBehavior(t *testing.T) {
	if os.Getenv(mainHelperEnv) == "1" {
		separator := 0
		for i, arg := range os.Args {
			if arg == "--" {
				separator = i
				break
			}
		}
		os.Args = append([]string{os.Args[0]}, os.Args[separator+1:]...)
		main()
		os.Exit(0)
		return
	}

	t.Run("print key exits successfully", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMainExitBehavior$", "--", "-print-key")
		cmd.Env = append(os.Environ(), mainHelperEnv+"=1")
		output, err := cmd.CombinedOutput()
		if ctx.Err() != nil {
			t.Fatal("main subprocess timed out")
		}
		if err != nil {
			t.Fatalf("main failed: %v\n%s", err, output)
		}
		key := strings.TrimSpace(string(output))
		decoded, err := hex.DecodeString(key)
		if err != nil || len(decoded) != 32 {
			t.Fatalf("stdout key = %q, err = %v", key, err)
		}
	})

	for _, test := range []struct {
		name string
		args []string
		want string
	}{
		{name: "flag error exits nonzero", args: []string{"-unknown"}, want: "flag provided but not defined"},
		{name: "session error exits nonzero", args: []string{"-api-key", "long-enough-key-123456", "-session", "missing.json"}, want: "touristrap: load session:"},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			args := append([]string{"-test.run=^TestMainExitBehavior$", "--"}, test.args...)
			cmd := exec.CommandContext(ctx, os.Args[0], args...)
			cmd.Env = append(os.Environ(), mainHelperEnv+"=1")
			cmd.Dir = t.TempDir()
			output, err := cmd.CombinedOutput()
			if ctx.Err() != nil {
				t.Fatal("main subprocess timed out")
			}
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
				t.Fatalf("error = %v, want exit status 1; output = %s", err, output)
			}
			if !strings.Contains(string(output), test.want) {
				t.Fatalf("output = %q, want substring %q", output, test.want)
			}
		})
	}
}

func TestRunPrintKeyAndProductionSessionError(t *testing.T) {
	oldArgs := os.Args
	oldStdout := os.Stdout
	oldStderr := os.Stderr
	t.Cleanup(func() { os.Args, os.Stdout, os.Stderr = oldArgs, oldStdout, oldStderr })

	stdout, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = stdout
	os.Args = []string{"touristrap", "-print-key"}
	if err := run(); err != nil {
		t.Fatalf("print-key run: %v", err)
	}
	if err := stdout.Close(); err != nil {
		t.Fatal(err)
	}
	output, err := os.ReadFile(stdout.Name())
	if err != nil {
		t.Fatal(err)
	}
	if len(strings.TrimSpace(string(output))) != 64 {
		t.Fatalf("stdout = %q", output)
	}

	os.Args = []string{"touristrap", "-api-key", "long-enough-key-123456", "-session", filepath.Join(t.TempDir(), "missing.json")}
	if err := run(); err == nil || !strings.Contains(err.Error(), "load session:") {
		t.Fatalf("missing session run error = %v", err)
	}
}
