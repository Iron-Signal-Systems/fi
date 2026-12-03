// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package spool

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

)

const publishBoundaryLockFileExclusive = 0x00000002
const publishBoundaryLockFileFailImmediately = 0x00000001
const publishBoundaryLockName = "spool-publish-boundary.lock"

var publishBoundaryKernel32 = syscall.NewLazyDLL("kernel32.dll")
var publishBoundaryLockFileEx = publishBoundaryKernel32.NewProc("LockFileEx")
var publishBoundaryUnlockFileEx = publishBoundaryKernel32.NewProc("UnlockFileEx")

type windowsPublishBoundaryGuard struct {
	file       *os.File
	overlapped syscall.Overlapped
}

// AcquirePublishBoundary obtains the machine-local FI spool publication guard.
// The guard uses a Windows byte-range file lock rather than a named mutex so it
// is process-safe and is not tied to the OS thread on which a Go goroutine ran.
// Collector writers hold it only while publishing one already-completed batch.
// Generation rollover obtains the same guard before replacing the active spool
// directory, so publication lands wholly before or after a rollover boundary.
// publishBoundaryStateDirFromSpool derives the lock location from the exact
// caller-owned spool root. FI first-release storage validation independently
// requires the spool and state directories to be siblings under custody.
// This package cannot import runtimeowner/config: custody itself depends on
// spool, and importing back creates a cycle. No ProgramData/FI/state fallback.
func publishBoundaryStateDirFromSpool(spoolDir string) (string, error) {
	if spoolDir == "" || !filepath.IsAbs(spoolDir) {
		return "", errors.New("FI publication boundary requires absolute approved spool directory")
	}
	spoolDir = filepath.Clean(spoolDir)
    if lane,active:=configuredAccountedLane(spoolDir);active&&lane==nil{return "",ErrBatchCapacityAuthority}
	if policy, ok := currentPolicy(); ok &&
		!strings.EqualFold(filepath.Clean(policy.Directory), spoolDir) {
        // The writer's physical path may normalize a DOS short name.
        // Independent mode has an installed real spool; accept only the
        // same native directory, not another producer or a path alias to it.
        if policy.ReleaseDirectory!=""{
            actual,e:=os.Lstat(spoolDir)
            expected,f:=os.Lstat(policy.Directory)
            if e==nil&&f==nil&&actual.IsDir()&&expected.IsDir()&&
                actual.Mode()&os.ModeSymlink==0&&expected.Mode()&os.ModeSymlink==0&&os.SameFile(actual,expected){
                return filepath.Join(filepath.Dir(policy.Directory),"state"),nil
            }
        }
		return "", fmt.Errorf("FI publication spool %q conflicts with configured spool policy %q",
			spoolDir, policy.Directory)
	}
	parent := filepath.Dir(spoolDir)
	if parent == spoolDir {
		return "", errors.New("FI spool directory has no custody parent")
	}
	return filepath.Join(parent, "state"), nil
}

func AcquirePublishBoundary(spoolDir string) (io.Closer, error) {
    return AcquirePublishBoundaryContext(context.Background(),spoolDir)
}

// AcquirePublishBoundaryContext waits only for the selected producer lock.
// Uncontended publication has no delay. A blocked sender can honor Stop
// without abandoning any in-progress directory rename transaction.
func AcquirePublishBoundaryContext(ctx context.Context,spoolDir string)(io.Closer,error){
    if ctx==nil{return nil,errors.New("FI publication context missing")}
    if err:=ctx.Err();err!=nil{return nil,err}
	stateDir, err := publishBoundaryStateDirFromSpool(spoolDir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create FI spool publish-boundary state directory: %w", err)
	}
	path := filepath.Join(stateDir, publishBoundaryLockName)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open FI spool publish-boundary lock: %w", err)
	}
	guard := &windowsPublishBoundaryGuard{file: file}
    for {
        if err:=ctx.Err();err!=nil{_ = file.Close();return nil,err}
        result,_,callErr:=publishBoundaryLockFileEx.Call(
            file.Fd(),
            uintptr(publishBoundaryLockFileExclusive|publishBoundaryLockFileFailImmediately),
            0,1,0,uintptr(unsafe.Pointer(&guard.overlapped)),
        )
        if result!=0{return guard,nil}
        if !errors.Is(callErr,syscall.Errno(33)){ // ERROR_LOCK_VIOLATION
            _=file.Close()
            if callErr!=nil&&callErr!=syscall.Errno(0){return nil,fmt.Errorf("lock FI spool publish boundary: %w",callErr)}
            return nil,errors.New("LockFileEx failed for FI spool publish boundary")
        }
        timer:=time.NewTimer(10*time.Millisecond)
        select{
        case <-ctx.Done():timer.Stop();_ = file.Close();return nil,ctx.Err()
        case <-timer.C:
        }
    }
}

func (guard *windowsPublishBoundaryGuard) Close() error {
	if guard == nil || guard.file == nil {
		return nil
	}
	result, _, callErr := publishBoundaryUnlockFileEx.Call(
		guard.file.Fd(),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&guard.overlapped)),
	)
	var unlockErr error
	if result == 0 {
		if callErr != nil && callErr != syscall.Errno(0) {
			unlockErr = fmt.Errorf("unlock FI spool publish boundary: %w", callErr)
		} else {
			unlockErr = errors.New("UnlockFileEx failed for FI spool publish boundary")
		}
	}
	closeErr := guard.file.Close()
	guard.file = nil
	return errors.Join(unlockErr, closeErr)
}
