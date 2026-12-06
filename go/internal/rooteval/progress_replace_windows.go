// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//go:build windows

package rooteval

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/windows"
)

// Replace the same already-synced temporary checkpoint. A transient
// sharing violation must not turn into a poisoned custody root.
func replaceProgressFile(from, to string) error {
	source, err := windows.UTF16PtrFromString(from)
	if err != nil { return err }
	dest, err := windows.UTF16PtrFromString(to)
	if err != nil { return err }
	return retryProgressReplace(func() error {
		return windows.MoveFileEx(source, dest, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
	}, 500*time.Millisecond, 5*time.Millisecond)
}

func retryProgressReplace(attempt func() error, limit, interval time.Duration) error {
	deadline := time.Now().Add(limit)
	for {
		err := attempt()
		if err == nil { return nil }
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) &&
			!errors.Is(err, windows.ERROR_SHARING_VIOLATION) &&
			!errors.Is(err, windows.ERROR_LOCK_VIOLATION) { return err }
		remaining := time.Until(deadline)
		if remaining <= 0 { return fmt.Errorf("checkpoint contention or access denial persisted: %w", err) }
		time.Sleep(min(remaining, interval))
	}
}
