// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package usncapture

import (
	"errors"
	"fmt"
	"time"
	"syscall"
	"unsafe"
)

var moveFileEx = syscall.NewLazyDLL("kernel32.dll").NewProc("MoveFileExW")

const moveReplaceExisting = 0x1
const moveWriteThrough = 0x8

func commitRename(from, to string) error {
	source, err := syscall.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	dest, err := syscall.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	// Only mutable source cursors are replaced while independent readers
	// may still have the previous file open. MoveFileExW can report
	// ACCESS_DENIED for this case even with FILE_SHARE_DELETE.
	cursor := sourceCursorPath(to)
	if cursor {
		unlock, err := lockSourceCursorBoundary(to, true)
		if err != nil { return fmt.Errorf("commit USN capture file %q: %w", to, err) }
		defer unlock()
	}
	attempt := func() error {
		result, _, callErr := moveFileEx.Call(uintptr(unsafe.Pointer(source)), uintptr(unsafe.Pointer(dest)), moveReplaceExisting|moveWriteThrough)
		if result == 0 { return callErr }
		return nil
	}
	var commitErr error
	if cursor {
		commitErr = retryCursorCommit(attempt, 500*time.Millisecond, 5*time.Millisecond)
	} else {
		commitErr = attempt()
	}
	if commitErr != nil {
		return fmt.Errorf("commit USN capture file %q: %w", to, commitErr)
	}
	return nil
}

// Retry the same synced temporary file, never a newly serialized cursor.
// A genuine ACL denial still fails closed at the bounded deadline.
func retryCursorCommit(attempt func() error, limit, interval time.Duration) error {
	deadline := time.Now().Add(limit)
	for {
		err := attempt()
		if err == nil { return nil }
		if !errors.Is(err, syscall.Errno(5)) && !errors.Is(err, syscall.Errno(32)) && !errors.Is(err, syscall.Errno(33)) { return err }
		remaining := time.Until(deadline)
		if remaining <= 0 { return fmt.Errorf("checkpoint replacement contention or access denial persisted: %w", err) }
		time.Sleep(min(remaining, interval))
	}
}
