// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package transportsender

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const generationMoveFileWriteThrough = 0x00000008

// Windows can transiently deny directory rename while another process (or
// filesystem filter) holds an incompatible directory handle. A persistent
// ACL denial is not corrected here: retries are strictly bounded and preserve
// the original directory, signed manifests, and fail-closed custody.
const generationMoveRetryAttempts = 11
const generationMoveRetryDelay = 200 * time.Millisecond

func retryableGenerationMoveError(err error) bool {
	return errors.Is(err, syscall.Errno(5)) || // ERROR_ACCESS_DENIED
		errors.Is(err, syscall.Errno(32)) || // ERROR_SHARING_VIOLATION
		errors.Is(err, syscall.Errno(33)) // ERROR_LOCK_VIOLATION
}


var generationMoveFileExW = syscall.NewLazyDLL("kernel32.dll").NewProc("MoveFileExW")

func publishGenerationDirectory(
	source string,
	destination string,
) error {
	// The Windows sender freezes the current active spool by renaming the
	// directory and promotes a newly-created rollover-next directory into the
	// active name. Secure that replacement before promotion so every rollover
	// preserves the FI active-spool security contract.
	if strings.HasPrefix(
		filepath.Base(
			source,
		),
		generationRolloverNextPrefix,
	) {
		if err := secureReplacementSpoolDirectory(
			source,
		); err != nil {
			return fmt.Errorf(
				"secure replacement FI active spool before promotion: %w",
				err,
			)
		}
	}

	sourcePtr, err := syscall.UTF16PtrFromString(
		source,
	)
	if err != nil {
		return err
	}
	destinationPtr, err := syscall.UTF16PtrFromString(
		destination,
	)
	if err != nil {
		return err
	}
	for attempt := 1; attempt <= generationMoveRetryAttempts; attempt++ {
		result, _, callErr := generationMoveFileExW.Call(
			uintptr(unsafe.Pointer(sourcePtr)),
			uintptr(unsafe.Pointer(destinationPtr)),
			uintptr(generationMoveFileWriteThrough),
		)
		if result != 0 {
			return nil
		}
		if callErr == nil || callErr == syscall.Errno(0) {
			return fmt.Errorf("MoveFileExW failed renaming FI directory %q to %q without an OS error", source, destination)
		}
		if !retryableGenerationMoveError(callErr) || attempt == generationMoveRetryAttempts {
			return fmt.Errorf(
				"MoveFileExW FI directory rename %q to %q failed after %d attempt(s): %w",
				source, destination, attempt, callErr,
			)
		}
		time.Sleep(generationMoveRetryDelay)
	}
	return errors.New("FI Windows directory rename retry limit exhausted")
}
