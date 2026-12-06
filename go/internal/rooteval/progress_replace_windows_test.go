// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//go:build windows

package rooteval

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestProgressReplaceRetriesTransientOnly(t *testing.T) {
	calls := 0
	err := retryProgressReplace(func() error {
		calls++
		if calls == 1 { return windows.ERROR_ACCESS_DENIED }
		if calls == 2 { return windows.ERROR_SHARING_VIOLATION }
		return nil
	}, time.Second, time.Millisecond)
	if err != nil || calls != 3 { t.Fatalf("retry: %d %v", calls, err) }
	calls = 0
	err = retryProgressReplace(func() error {
		calls++
		return windows.ERROR_PATH_NOT_FOUND
	}, time.Second, time.Millisecond)
	if !errors.Is(err, windows.ERROR_PATH_NOT_FOUND) || calls != 1 { t.Fatalf("unexpected retry: %d %v", calls, err) }
	err = retryProgressReplace(func() error { return windows.ERROR_ACCESS_DENIED }, 0, time.Millisecond)
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) { t.Fatalf("persistent error lost: %v", err) }
}

func TestProgressReplacementPreservesExactBytes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "progress.json")
	if err := writeProgressFile(dir, []byte("old"), true); err != nil { t.Fatal(err) }
	if err := writeProgressFile(dir, []byte("new"), false); err != nil { t.Fatal(err) }
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "new" { t.Fatalf("replacement: %q %v", got, err) }
}
