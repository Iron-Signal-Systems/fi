// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package runtimeowner

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/Iron-Signal-Systems/fi/go/internal/config"
)

func TestDefaultPathUsesFIStateDir(t *testing.T) {
	stateDir := t.TempDir()
	t.Setenv("FI_STATE_DIR", stateDir)

	got, err := DefaultPath()
	if err != nil {
		t.Fatal(err)
	}

	want := filepath.Join(
		stateDir,
		DefaultLockFileName,
	)

	if got != want {
		t.Fatalf(
			"path = %q, want %q",
			got,
			want,
		)
	}
}

func TestAcquirePathIsExclusive(t *testing.T) {
	path := filepath.Join(
		t.TempDir(),
		DefaultLockFileName,
	)

	first, err := AcquirePath(path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()

	second, err := AcquirePath(path)

	if second != nil {
		_ = second.Close()
		t.Fatal(
			"second ownership acquisition unexpectedly succeeded",
		)
	}

	if !errors.Is(err, ErrAlreadyHeld) {
		t.Fatalf(
			"error = %v, want ErrAlreadyHeld",
			err,
		)
	}

	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	third, err := AcquirePath(path)
	if err != nil {
		t.Fatalf(
			"acquire after release: %v",
			err,
		)
	}

	if err := third.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestAcquireSenderIsExclusive(t *testing.T) {
	t.Setenv(
		"FI_STATE_DIR",
		t.TempDir(),
	)

	first, err := AcquireSender()
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()

	second, err := AcquireSender()

	if second != nil {
		_ = second.Close()
		t.Fatal(
			"second sender ownership acquisition unexpectedly succeeded",
		)
	}

	if !errors.Is(err, ErrAlreadyHeld) {
		t.Fatalf(
			"error = %v, want ErrAlreadyHeld",
			err,
		)
	}
}

func TestOwnershipCloseIsIdempotent(t *testing.T) {
	ownership, err := AcquirePath(
		filepath.Join(
			t.TempDir(),
			DefaultLockFileName,
		),
	)
	if err != nil {
		t.Fatal(err)
	}

	if err := ownership.Close(); err != nil {
		t.Fatal(err)
	}

	if err := ownership.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSenderPathUsesFIStateDir(t *testing.T) {
	stateDir := t.TempDir()
	t.Setenv("FI_STATE_DIR", stateDir)

	got, err := SenderPath()
	if err != nil {
		t.Fatal(err)
	}

	want := filepath.Join(
		stateDir,
		SenderLockFileName,
	)

	if got != want {
		t.Fatalf(
			"path = %q, want %q",
			got,
			want,
		)
	}
}


func TestFIv1RuntimeOwnershipUsesSealedNativeCustodyStateNotOldDefault(t *testing.T) {
	value := config.Config{
		Storage: config.StorageSettings{
			StateDir: `C:\ProgramData\FI\custody\state`,
		},
	}
	got, err := configuredRuntimeStateRoot(value, "")
	if err != nil { t.Fatalf("valid protected v1 state root rejected: %v",err) }
	want := `C:\ProgramData\FI\custody\state`
	if got != want { t.Fatalf("runtime lock root=%q want=%q",got,want) }
	for _, name := range []string{DefaultLockFileName, SenderLockFileName} {
		target:=filepath.Join(got,name)
		if filepath.Dir(target)!=want {
			t.Fatalf("FI runtime lock escaped native custody: %q",target)
		}
	}
	if _,err:=configuredRuntimeStateRoot(value,`C:\ProgramData\FI\state`);err==nil {
		t.Fatal("legacy FI_STATE_DIR override silently redirected protected native custody lock")
	}
	value.Storage.StateDir = ""
	if _,err:=configuredRuntimeStateRoot(value,"");err==nil {
		t.Fatal("missing configured state root silently fell back to FI legacy path")
	}
}
