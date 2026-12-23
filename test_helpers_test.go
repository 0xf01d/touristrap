package main

import (
	"os"
	"path/filepath"
	"testing"
)

func privateSessionDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func privateSessionPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(privateSessionDir(t), "session.json")
}
