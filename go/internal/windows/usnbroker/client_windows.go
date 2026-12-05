// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package usnbroker

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"time"
	"unsafe"

	"github.com/Iron-Signal-Systems/fi/go/internal/windows/auditpolicy"
	"golang.org/x/sys/windows"
)

const (
	PipePath = `\\.\pipe\FI-USN`

	connectAttempts = 20
	connectDelay    = 50 * time.Millisecond

	windowsErrorNotAllAssigned   = 1300
	windowsErrorPrivilegeNotHeld = 1314
)

var ErrSACLPrivilegeUnavailable = errors.New("FIUSNReader SeSecurityPrivilege unavailable")

// CheckContainment asks FIUSNReader to determine whether one exact NTFS object
// identity is currently inside governedRoot. The privileged helper returns only
// a mechanical containment result; it does not return the resolved path,
// metadata, security information, or file content.
func CheckContainment(
	ctx context.Context,
	governedRoot string,
	fileReferenceNumber uint64,
	sequenceNumber uint16,
) (ContainmentResult, error) {
	result, err := roundTrip(ctx, request{
		Operation:           operationContainment,
		GovernedRoot:        governedRoot,
		FileReferenceNumber: fileReferenceNumber,
		SequenceNumber:      sequenceNumber,
	})
	if err != nil {
		return 0, err
	}
	if result.Journal != (Journal{}) {
		return 0, errors.New("FIUSNReader containment unexpectedly returned journal state")
	}
	if len(result.Data) != 1 {
		return 0, errors.New("FIUSNReader containment returned an invalid result length")
	}

	value := ContainmentResult(result.Data[0])
	switch value {
	case ContainmentContained, ContainmentOutside, ContainmentUnavailable:
		return value, nil
	default:
		return 0, errors.New("FIUSNReader containment returned an invalid result")
	}
}

// Query asks the local FIUSNReader service for the current USN journal state
// of the volume containing governedRoot.
func Query(ctx context.Context, governedRoot string) (Journal, error) {
	result, err := roundTrip(ctx, request{
		Operation:    operationQuery,
		GovernedRoot: governedRoot,
	})
	if err != nil {
		return Journal{}, err
	}
	if len(result.Data) != 0 {
		return Journal{}, errors.New("FIUSNReader query unexpectedly returned raw USN data")
	}
	if err := validateJournal(result.Journal); err != nil {
		return Journal{}, err
	}
	return result.Journal, nil
}

// Read asks the local FIUSNReader service for one bounded raw USN buffer. The
// caller remains responsible for parsing the returned data.
func Read(ctx context.Context, governedRoot string, startUSN int64) (Journal, []byte, error) {
	result, err := roundTrip(ctx, request{
		Operation:    operationRead,
		GovernedRoot: governedRoot,
		StartUSN:     startUSN,
	})
	if err != nil {
		return Journal{}, nil, err
	}
	if err := validateJournal(result.Journal); err != nil {
		return Journal{}, nil, err
	}
	if len(result.Data) < 8 || len(result.Data) > MaxUSNDataBytes {
		return Journal{}, nil, errors.New("FIUSNReader returned an invalid USN buffer length")
	}
	return result.Journal, result.Data, nil
}

// QueryAuditPolicies requests the fixed FI effective audit-policy observations.
// No arbitrary GUID, root, mask or policy-mutation parameter is accepted.
func QueryAuditPolicies(ctx context.Context) ([]uint32, error) {
	result, err := roundTrip(ctx, request{Operation: operationAuditPolicy})
	if err != nil {
		return nil, err
	}
	if result.Journal != (Journal{}) {
		return nil, errors.New("FIUSNReader audit-policy response contained a USN journal")
	}
	const policyCount = 4
	if len(auditpolicy.Required()) != policyCount || len(result.Data) != policyCount*4 {
		return nil, fmt.Errorf("FIUSNReader audit-policy response contract mismatch: %d bytes", len(result.Data))
	}
	flags := make([]uint32, policyCount)
	for i := range flags {
		flags[i] = binary.LittleEndian.Uint32(result.Data[i*4 : (i+1)*4])
	}
	return flags, nil
}

// ReadServerBaselineSACL is a DISTINCT privileged helper operation. FIUSNReader
// must independently verify the frozen local NTFS source and durable active
// server-baseline run, then durably audit authorization and the outcome.
// It cannot use the governed-root SACL authorization as a volume wildcard.
func ReadServerBaselineSACL(
 ctx context.Context, volumeRoot, sourceScopeID, runID string,
 fileReferenceNumber uint64, sequenceNumber uint16,
)([]byte,error){
 result,err:=roundTrip(ctx,request{
  Operation:operationServerBaselineSACL,
  GovernedRoot:volumeRoot,BaselineScopeID:sourceScopeID,BaselineRunID:runID,
  FileReferenceNumber:fileReferenceNumber,SequenceNumber:sequenceNumber,
 })
 if err!=nil{
  var remote *remoteError
  if errors.As(err,&remote)&&
   (remote.Code==windowsErrorNotAllAssigned||remote.Code==windowsErrorPrivilegeNotHeld){
   return nil,fmt.Errorf("%w: %v",ErrSACLPrivilegeUnavailable,err)
  }
  return nil,err
 }
 if result.Journal!=(Journal{})||len(result.Data)==0||len(result.Data)>MaxSACLDescriptorBytes{
  return nil,errors.New("FI privileged baseline SACL response violated bounded descriptor contract")
 }
 return result.Data,nil
}

// ReadSACL asks FIUSNReader for the bounded raw SACL descriptor of one exact
// NTFS object identity inside governedRoot. Parsing remains in FICollector.
func ReadSACL(
	ctx context.Context,
	governedRoot string,
	fileReferenceNumber uint64,
	sequenceNumber uint16,
) ([]byte, error) {
	result, err := roundTrip(ctx, request{
		Operation:           operationSACL,
		GovernedRoot:        governedRoot,
		FileReferenceNumber: fileReferenceNumber,
		SequenceNumber:      sequenceNumber,
	})
	if err != nil {
		var remote *remoteError
		if errors.As(err, &remote) &&
			(remote.Code == windowsErrorNotAllAssigned || remote.Code == windowsErrorPrivilegeNotHeld) {
			return nil, fmt.Errorf("%w: %v", ErrSACLPrivilegeUnavailable, err)
		}
		return nil, err
	}
	if result.Journal != (Journal{}) {
		return nil, errors.New("FIUSNReader SACL read unexpectedly returned journal state")
	}
	if len(result.Data) == 0 || len(result.Data) > MaxSACLDescriptorBytes {
		return nil, errors.New("FIUSNReader returned an invalid SACL descriptor length")
	}
	return result.Data, nil
}

var waitNamedPipe = windows.NewLazySystemDLL("kernel32.dll").NewProc("WaitNamedPipeW")

// A busy listener is not a reason to sleep for an entire retry interval.
// WaitNamedPipeW wakes when an instance is available, with a bounded wait
// slice so cancellation and the original connection deadline remain enforced.
func waitForUSNPipe(name *uint16, timeout time.Duration) error {
    milliseconds := (timeout + time.Millisecond - 1) / time.Millisecond
    if milliseconds < 1 { milliseconds = 1 }
    ok, _, err := waitNamedPipe.Call(uintptr(unsafe.Pointer(name)), uintptr(milliseconds))
    runtime.KeepAlive(name)
    if ok == 0 { return err }
    return nil
}

func connect(ctx context.Context) (windows.Handle, error) {
    if ctx == nil { ctx = context.Background() }
    pipeUnits, err := windows.UTF16PtrFromString(PipePath)
    if err != nil { return windows.InvalidHandle, err }
    return connectUSNPipe(ctx, pipeUnits, time.Duration(connectAttempts)*connectDelay)
}

func connectUSNPipe(ctx context.Context, pipeUnits *uint16, budget time.Duration) (windows.Handle,error) {
    deadline := time.Now().Add(budget)
    var lastErr error
    for {
        if err := ctx.Err(); err != nil { return windows.InvalidHandle, err }
        if lastErr != nil && !time.Now().Before(deadline) { break }
        handle, openErr := windows.CreateFile(
            pipeUnits, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil,
            windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
        if openErr == nil { return handle,nil }
        lastErr = openErr
        if openErr != windows.ERROR_PIPE_BUSY && openErr != windows.ERROR_FILE_NOT_FOUND {
            return windows.InvalidHandle, fmt.Errorf("connect FIUSNReader pipe: %w",openErr)
        }
        remaining := time.Until(deadline)
        if remaining <= 0 { break }
        delay := connectDelay
        if remaining < delay { delay = remaining }
        if openErr == windows.ERROR_PIPE_BUSY {
            waitErr := waitForUSNPipe(pipeUnits, delay)
            if waitErr == nil || errors.Is(waitErr,windows.ERROR_SEM_TIMEOUT) {
                continue
            }
            if !errors.Is(waitErr,windows.ERROR_FILE_NOT_FOUND) &&
               !errors.Is(waitErr,windows.ERROR_PIPE_BUSY) {
                return windows.InvalidHandle,fmt.Errorf("wait for FIUSNReader pipe: %w",waitErr)
            }
        }
        // Only an absent/vanished endpoint needs a bounded backoff.
        timer := time.NewTimer(delay)
        select {
        case <-ctx.Done(): timer.Stop(); return windows.InvalidHandle,ctx.Err()
        case <-timer.C:
        }
    }
    return windows.InvalidHandle,fmt.Errorf("FIUSNReader pipe unavailable: %w",lastErr)
}

func roundTrip(ctx context.Context, value request) (response, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return response{}, err
	}

	handle, err := connect(ctx)
	if err != nil {
		return response{}, err
	}
	defer windows.CloseHandle(handle)

	stream := handleIO{handle: handle}
	if err := writeRequest(stream, value); err != nil {
		return response{}, fmt.Errorf("write FIUSNReader request: %w", err)
	}
	result, err := readResponse(stream)
	if err != nil {
		return response{}, fmt.Errorf("read FIUSNReader response: %w", err)
	}
	if result.Error != "" {
		return response{}, &remoteError{Code: result.ErrorCode, Message: result.Error}
	}
	if err := ctx.Err(); err != nil {
		return response{}, err
	}
	return result, nil
}

func validateJournal(value Journal) error {
	if value.FirstUSN < 0 || value.NextUSN < 0 || value.LowestValidUSN < 0 || value.MaxUSN < 0 {
		return errors.New("FIUSNReader returned invalid journal state")
	}
	return nil
}

// QueryConfiguredAuditWitness requests only the helper's fixed native ACL
// witness. No caller-selected path, SID, file identity, or content read.
func QueryConfiguredAuditWitness(ctx context.Context)(string,error){
 result,err:=roundTrip(ctx,request{Operation:operationConfiguredAuditWitness})
 if err!=nil{return "",err}
 witness:=string(result.Data)
 if !validConfiguredAuditWitness(witness){return "",errors.New("FI configured audit broker returned invalid witness")}
 return witness,nil
}
