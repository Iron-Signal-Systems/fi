// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package spool

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFIv1PublishBoundaryCannotCreateLegacyState(t *testing.T) {
	programData := t.TempDir()
	nativeState := t.TempDir()
	t.Setenv("ProgramData", programData)
	t.Setenv("FI_STATE_DIR", nativeState)
	guard, err := AcquirePublishBoundary()
	if err != nil { t.Fatalf("acquire sealed FI publish boundary: %v", err) }
	if err := guard.Close(); err != nil { t.Fatal(err) }
	if info, err := os.Lstat(filepath.Join(nativeState, publishBoundaryLockName)); err != nil ||
		!info.Mode().IsRegular() {
		t.Fatalf("publication boundary not created in configured custody state: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(programData,"FI","state")); !os.IsNotExist(err) {
		t.Fatalf("FI publication boundary created unowned legacy state root: %v",err)
	}
}
