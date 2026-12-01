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

// Another Windows process may briefly inspect the active spool directory
// without FILE_SHARE_DELETE, even while FI's publication byte-range lock is
// held. A single MoveFileExW attempt is therefore not a safe rollover
// handoff. Retries are bounded; no rename ever overwrites a destination,
// and permanent access-denied errors remain terminal.
const generationRenameSharingRetryWindow = 4 * time.Second
const generationRenameSharingRetryInterval = 50 * time.Millisecond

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
    // Retry only the documented sharing violation while holding FI's
    // publication boundary at the caller. No stage, cursor or generation
    // witness advances until the exact write-through rename succeeds.
    return retryGenerationWriteThroughMove(
        func() error {
            result, _, callErr := generationMoveFileExW.Call(
                uintptr(unsafe.Pointer(sourcePtr)),
                uintptr(unsafe.Pointer(destinationPtr)),
                uintptr(generationMoveFileWriteThrough),
            )
            if result != 0 { return nil }
            if callErr != nil && callErr != syscall.Errno(0) {
                return callErr
            }
            return errors.New("MoveFileExW failed publishing FI generation directory")
        },
        generationRenameSharingRetryWindow,
        generationRenameSharingRetryInterval,
    )
}


// retryGenerationWriteThroughMove retries transient ERROR_SHARING_VIOLATION
// only. ERROR_ACCESS_DENIED is not silently interpreted as a race: it can
// mean the sender gMSA lacks DELETE permission on the original spool or
// destination parent. The original filesystem error remains available to
// operations and support diagnostics.
func retryGenerationWriteThroughMove(move func()error, window, interval time.Duration)error{
    if move==nil || window<=0 || interval<=0 {
        return errors.New("FI generation rename retry policy invalid")
    }
    deadline:=time.Now().Add(window)
    attempts:=0
    for {
        err:=move()
        if err==nil{return nil}
        attempts++
        if !errors.Is(err,syscall.Errno(32)) {
            return fmt.Errorf("FI generation write-through directory rename (attempts=%d): %w",attempts,err)
        }
        remaining:=time.Until(deadline)
        if remaining<=0{
            return fmt.Errorf("FI generation write-through directory rename sharing violation persisted after %d attempts: %w",attempts,err)
        }
        if remaining<interval{
            time.Sleep(remaining)
        }else{
            time.Sleep(interval)
        }
    }
}
