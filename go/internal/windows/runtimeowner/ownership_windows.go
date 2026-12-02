// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package runtimeowner

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

const (
	DefaultLockFileName = "collector-runtime.lock"
	SenderLockFileName  = "sender-runtime.lock"
)

var ErrAlreadyHeld = errors.New(
	"FI Windows runtime ownership is already held",
)

// Ownership is one exclusive host-local FI runtime handle.
//
// The lock file is intentionally persistent. Ownership is represented by the
// open Windows file handle with share mode zero, not by file existence. Process
// termination closes the handle automatically, so a stale lock file after a
// crash does not block a later runtime start.
type Ownership struct {
	path   string
	handle syscall.Handle
	closed bool
}

func Acquire() (*Ownership, error) {
	path, err := DefaultPath()
	if err != nil {
		return nil, err
	}

	return AcquirePath(path)
}

func AcquirePath(path string) (*Ownership, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New(
			"runtime ownership path is empty",
		)
	}

	if err := os.MkdirAll(
		filepath.Dir(path),
		0700,
	); err != nil {
		return nil, fmt.Errorf(
			"create runtime ownership directory: %w",
			err,
		)
	}

	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}

	handle, err := syscall.CreateFile(
		pathPtr,
		syscall.GENERIC_READ|syscall.GENERIC_WRITE,
		0,
		nil,
		syscall.OPEN_ALWAYS,
		syscall.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		// ERROR_SHARING_VIOLATION = 32. The syscall package does not expose a
		// named constant for it on all supported Go versions.
		if errors.Is(err, syscall.Errno(32)) {
			return nil, fmt.Errorf(
				"%w: %s",
				ErrAlreadyHeld,
				path,
			)
		}

		return nil, fmt.Errorf(
			"open runtime ownership file %q: %w",
			path,
			err,
		)
	}

	return &Ownership{
		path:   path,
		handle: handle,
	}, nil
}

func AcquireSender() (*Ownership, error) {
	path, err := SenderPath()
	if err != nil {
		return nil, err
	}

	return AcquirePath(path)
}

func (ownership *Ownership) Close() error {
	if ownership == nil || ownership.closed {
		return nil
	}

	ownership.closed = true

	if err := syscall.CloseHandle(
		ownership.handle,
	); err != nil {
		return fmt.Errorf(
			"close runtime ownership file %q: %w",
			ownership.path,
			err,
		)
	}

	return nil
}

func DefaultPath() (string, error) {
	return defaultRuntimePath(DefaultLockFileName)
}

func (ownership *Ownership) Path() string {
	if ownership == nil {
		return ""
	}

	return ownership.path
}

func SenderPath() (string, error) {
	return defaultRuntimePath(SenderLockFileName)
}

func defaultRuntimePath(lockFileName string) (string, error) {
	// FI v1 stores all exclusive runtime ownership inside the configured,
	// protected native custody state root. The old %ProgramData%/FI/state
	// default is NOT an authorized first-release writer location.
	override := strings.TrimSpace(os.Getenv("FI_STATE_DIR"))
	installed, _, err := config.LoadDefault()
	if err != nil {
		// Unit/isolated fixture code still exercises AcquirePath and the
		// explicit FI_STATE_DIR path when no installed FI config exists.
		// An invalid *present* config must never be bypassed.
		if errors.Is(err, os.ErrNotExist) && override != "" {
			if !filepath.IsAbs(override) {
				return "", errors.New("FI runtime fixture state path must be absolute")
			}
			return filepath.Join(filepath.Clean(override), lockFileName), nil
		}
		return "", fmt.Errorf("load installed FI custody state authority for runtime ownership: %w", err)
	}
    if lockFileName==DefaultLockFileName && installed.Storage.Layout==config.IndependentStorageLayout{
        state,err:=independentBoundState(installed,override)
        if err!=nil{return "",err}
        return filepath.Join(state,lockFileName),nil
    }
    if lockFileName==SenderLockFileName && installed.Storage.Layout==config.IndependentStorageLayout{
        layout,err:=ficustody.NewIndependentWindowsLayout(installed.Storage.CustodyRoot)
        if err!=nil{return "",err}
        state:=layout.SenderState()
        if override!=""&&!strings.EqualFold(filepath.Clean(override),state){
            return "",errors.New("FI_STATE_DIR conflicts with independent sender state")
        }
        return filepath.Join(state,lockFileName),nil
    }
	base, err := configuredRuntimeStateRoot(installed, override)
	if err != nil {
		return "", err
	}
	return filepath.Join(base, lockFileName), nil
}

// Only the installed and validated FI configuration may designate a writer
// lock location. A conflicting environment variable is an error, not a
// silent alternate source of ownership or an escape from native custody.
func configuredRuntimeStateRoot(installed config.Config, override string) (string, error) {
	base := strings.TrimSpace(installed.Storage.StateDir)
	if base == "" || !filepath.IsAbs(base) {
		return "", errors.New("installed FI state root is absent or not absolute")
	}
	base = filepath.Clean(base)
	if override != "" && !strings.EqualFold(filepath.Clean(override), base) {
		return "", fmt.Errorf("FI_STATE_DIR=%q conflicts with sealed storage.state_dir=%q", override, base)
	}
	return base, nil
}
