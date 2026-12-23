package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// saveSessionOps permits deterministic failure injection in tests.
func TestSaveSessionInjectableOpsContract(t *testing.T) {
	ops := defaultSaveSessionOps()
	if ops.createTemp == nil || ops.remove == nil || ops.rename == nil || ops.marshal == nil || ops.mkdirAll == nil {
		t.Fatal("default saveSessionOps must wire every operation")
	}
}

type failingSessionFile struct {
	name     string
	writeErr error
	syncErr  error
	closeErr error
	closed   bool
}

func (f *failingSessionFile) Name() string { return f.name }
func (f *failingSessionFile) Write([]byte) (int, error) {
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	return len([]byte(`{}`)), nil
}
func (f *failingSessionFile) Sync() error  { return f.syncErr }
func (f *failingSessionFile) Close() error { f.closed = true; return f.closeErr }

func TestSaveSessionFileOperationFailures(t *testing.T) {
	for _, test := range []struct {
		name       string
		marshalErr error
		createErr  error
		writeErr   error
		syncErr    error
		closeErr   error
		renameErr  error
	}{
		{name: "marshal", marshalErr: errors.New("marshal failed")},
		{name: "create temp", createErr: errors.New("create failed")},
		{name: "write", writeErr: errors.New("write failed")},
		{name: "sync", syncErr: errors.New("sync failed")},
		{name: "close", closeErr: errors.New("close failed")},
		{name: "rename", renameErr: errors.New("rename failed")},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := privateSessionDir(t)
			tmp := filepath.Join(dir, ".session-test.tmp")
			file := &failingSessionFile{name: tmp, writeErr: test.writeErr, syncErr: test.syncErr, closeErr: test.closeErr}
			removed := false
			ops := saveSessionOps{
				marshal:  func(any) ([]byte, error) { return []byte(`{}`), test.marshalErr },
				mkdirAll: os.MkdirAll,
				createTemp: func(string, string) (sessionTempFile, error) {
					return file, test.createErr
				},
				remove: func(string) error { removed = true; return nil },
				rename: func(string, string) error { return test.renameErr },
			}
			err := saveSessionWithOps(filepath.Join(dir, "session.json"), Session{}, ops)
			if err == nil {
				t.Fatal("expected injected operation to fail")
			}
			if test.createErr == nil && test.marshalErr == nil && !removed {
				t.Fatal("temporary file was not cleaned up")
			}
			if (test.writeErr != nil || test.syncErr != nil) && !file.closed {
				t.Fatal("file was not closed after write/sync failure")
			}
			if test.closeErr != nil && !file.closed {
				t.Fatal("close was not attempted")
			}
		})
	}
}

func TestSaveSessionMkdirFailure(t *testing.T) {
	ops := defaultSaveSessionOps()
	want := errors.New("mkdir failed")
	ops.mkdirAll = func(string, os.FileMode) error { return want }
	path := filepath.Join(t.TempDir(), "missing", "session.json")
	if err := saveSessionWithOps(path, Session{}, ops); !errors.Is(err, want) {
		t.Fatalf("mkdir error = %v, want %v", err, want)
	}
}

func TestSaveSessionRealFileStillHasPrivateModes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "session.json")
	if err := SaveSession(path, Session{Client: "cookie", UserAgent: "agent"}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o", info.Mode().Perm())
	}
	leftovers, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".session-*.tmp"))
	if err != nil || len(leftovers) != 0 {
		t.Fatalf("leftovers = %v, err = %v", leftovers, err)
	}
}
