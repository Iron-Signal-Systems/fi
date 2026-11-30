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
	custody := filepath.Join(t.TempDir(), "custody")
	spoolRoot := filepath.Join(custody, "spool")
	nativeState := filepath.Join(custody, "state")
	t.Setenv("ProgramData", programData)
	guard, err := AcquirePublishBoundary(spoolRoot)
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


func TestFIv1PublishBoundaryRejectsUnscopedOrNonabsolutePath(t *testing.T) {
	for _, path := range []string{"", "spool", "."} {
		if _, err := publishBoundaryStateDirFromSpool(path); err == nil {
			t.Fatalf("FI publication lock accepted unsafe path %q", path)
		}
	}
}
