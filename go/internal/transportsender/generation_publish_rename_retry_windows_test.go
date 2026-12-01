// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package transportsender

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// This test uses an actual Windows directory handle deliberately opened
// without FILE_SHARE_DELETE. The sender must tolerate a *brief* competing
// handle, then rename the exact original directory without copying, deleting,
// or rewriting its custody contents. Permanent denial is still fail-closed.
func TestGenerationDirectoryMoveRecoversTransientWindowsDeleteShareConflict(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "spool")
	rawRoot := filepath.Join(root, "generation-raw")
	destination := filepath.Join(rawRoot, "generation-rename-test")
	if err := os.Mkdir(source, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(rawRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	const fileName = "batch-preserved.jsonl"
	const contents = "retained original evidence\n"
	if err := os.WriteFile(filepath.Join(source, fileName), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	// Match 22B's protected rotating spool: Administrators/SYSTEM RX,
	// OWNER RIGHTS Modify (without WRITE_DAC/WRITE_OWNER).
	if err := secureReplacementSpoolDirectory(source); err != nil {
		t.Fatalf("apply FI protected spool fixture ACL: %v", err)
	}

	pointer, err := syscall.UTF16PtrFromString(source)
	if err != nil {
		t.Fatal(err)
	}
	// Hold the *directory itself* open, with NO FILE_SHARE_DELETE.
	handle, err := syscall.CreateFile(
		pointer,
		syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		t.Fatalf("create native Windows share-delete conflict: %v", err)
	}
	released := make(chan struct{})
	go func() {
		time.Sleep(350 * time.Millisecond)
		_ = syscall.CloseHandle(handle)
		close(released)
	}()
	started := time.Now()
	err = publishGenerationDirectory(source, destination)
	<-released
	if err != nil {
		t.Fatalf("bounded Windows rollover failed after temporary open handle: %v", err)
	}
	if time.Since(started) < 200*time.Millisecond {
		t.Fatal("rename succeeded before native no-delete-share handle was released")
	}
	original, err := os.ReadFile(filepath.Join(destination, fileName))
	if err != nil || string(original) != contents {
		t.Fatalf("frozen generation lost or rewrote original custody contents: %q %v", original, err)
	}
	if _, err := os.Lstat(source); !os.IsNotExist(err) {
		t.Fatalf("source directory remained after atomic rename: %v", err)
	}
}

func TestGenerationDirectoryMoveFailClosedOnPermanentPathError(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "missing-source")
	dest := filepath.Join(root, "frozen")
	err := publishGenerationDirectory(source, dest)
	if err == nil || !strings.Contains(err.Error(), source) ||
		!strings.Contains(err.Error(), dest) {
		t.Fatalf("permanent path failure must retain exact rename evidence: %v", err)
	}
	if _, statErr := os.Lstat(dest); !os.IsNotExist(statErr) {
		t.Fatalf("failed rename created destination: %v", statErr)
	}
}
