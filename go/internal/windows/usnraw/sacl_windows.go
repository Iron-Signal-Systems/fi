// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package usnraw

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	saclAccessSystemSecurity       = 0x01000000
	saclSecurityInformation        = 0x00000008
	saclMaximumDescriptorBytes     = 128 * 1024
	saclPrivilegeEnabled           = 0x00000002
	saclWindowsErrorNotAllAssigned = syscall.Errno(1300)
)

type saclLUID struct {
	LowPart  uint32
	HighPart int32
}

type saclLUIDAndAttributes struct {
	LUID       saclLUID
	Attributes uint32
}

type saclTokenPrivileges struct {
	PrivilegeCount uint32
	Privileges     [1]saclLUIDAndAttributes
}

var (
	saclAdvapi32                    = syscall.NewLazyDLL("advapi32.dll")
	procSACLAdjustTokenPrivileges   = saclAdvapi32.NewProc("AdjustTokenPrivileges")
	procSACLGetKernelObjectSecurity = saclAdvapi32.NewProc("GetKernelObjectSecurity")
	procSACLLookupPrivilegeValueW   = saclAdvapi32.NewProc("LookupPrivilegeValueW")
)

// ReadSACL returns the raw self-relative SACL security descriptor for one exact
// NTFS object identity inside governedRoot. The privileged package performs only
// mechanical authorization, containment, scoped privilege enablement, and
// descriptor retrieval. It does not parse or interpret the SACL.
func ReadSACL(
	governedRoot string,
	fileReferenceNumber uint64,
	sequenceNumber uint16,
) (data []byte, err error) {
	if fileReferenceNumber >= 1<<48 {
		return nil, errors.New("file reference number exceeds 48-bit NTFS record number")
	}
	if _, err := DriveForRoot(governedRoot); err != nil {
		return nil, err
	}

	rootHandle, err := containmentOpenPath(governedRoot)
	if err != nil {
		return nil, err
	}
	defer syscall.CloseHandle(rootHandle)

	rootPath, err := containmentFinalVolumePath(rootHandle)
	if err != nil {
		return nil, err
	}

    return withSACLThreadToken(enableSACLPrivilege,func()([]byte,error){
        targetHandle,err:=containmentOpenFileByIDAccess(
            rootHandle,fileReferenceNumber,sequenceNumber,saclAccessSystemSecurity,
        )
        if err!=nil{return nil,err}
        defer syscall.CloseHandle(targetHandle)
        targetPath,err:=containmentFinalVolumePath(targetHandle)
        if err!=nil{return nil,err}
        if !containmentPathContainedBy(rootPath,targetPath){
            return nil,syscall.ERROR_ACCESS_DENIED
        }
        return readSACLDescriptor(targetHandle)
    })
}

// Run each privileged read on a private, pinned OS thread using a duplicate
// of the helper's own process token. Never adjust the shared process token,
// impersonate the client for the read, or enable a privilege not assigned
// to the helper. The duplicate is discarded after reverting impersonation.
// If cleanup fails, withhold the result and retire the locked thread by
// letting its goroutine exit without UnlockOSThread (Go runtime contract).
func withSACLThreadToken(prepare func(windows.Token)error,work func()([]byte,error))([]byte,error){
    type outcome struct{data []byte;err error}
    done:=make(chan outcome,1)
    go func(){
        runtime.LockOSThread()
        reusable:=true
        var result outcome
        defer func(){
            if reusable{runtime.UnlockOSThread()}
            done<-result
        }()
        // A preexisting impersonation token is never silently overwritten.
        var existing windows.Token
        if err:=windows.OpenThreadToken(windows.CurrentThread(),windows.TOKEN_QUERY,true,&existing);err==nil{
            _=existing.Close()
            reusable=false
            result.err=errors.New("unexpected existing impersonation on FI SACL worker thread")
            return
        }else if !errors.Is(err,windows.ERROR_NO_TOKEN){
            reusable=false
            result.err=fmt.Errorf("verify clean FI SACL worker thread: %w",err)
            return
        }
        var primary windows.Token
        if err:=windows.OpenProcessToken(windows.CurrentProcess(),windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY,&primary);err!=nil{
            result.err=fmt.Errorf("open FI helper token for duplication: %w",err)
            return
        }
        var token windows.Token
        err:=windows.DuplicateTokenEx(primary,
            windows.TOKEN_QUERY|windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_IMPERSONATE,
            nil,windows.SecurityImpersonation,windows.TokenImpersonation,&token)
        closeErr:=primary.Close()
        if err!=nil{
            result.err=errors.Join(fmt.Errorf("duplicate FI helper impersonation token: %w",err),closeErr)
            return
        }
        defer func(){
            if err:=token.Close();err!=nil{
                result.data=nil
                result.err=errors.Join(result.err,fmt.Errorf("close FI SACL worker token: %w",err))
            }
        }()
        if closeErr!=nil{result.err=closeErr;return}
        if err:=prepare(token);err!=nil{result.err=err;return}
        if err:=windows.SetThreadToken(nil,token);err!=nil{
            result.err=fmt.Errorf("attach FI SACL worker token: %w",err)
            return
        }
        defer func(){
            if err:=windows.RevertToSelf();err!=nil{
                reusable=false
                result.data=nil
                result.err=errors.Join(result.err,fmt.Errorf("revert FI SACL worker impersonation: %w",err))
                return
            }
            var unexpected windows.Token
            err:=windows.OpenThreadToken(windows.CurrentThread(),windows.TOKEN_QUERY,true,&unexpected)
            if err==nil{_ =unexpected.Close()}
            if !errors.Is(err,windows.ERROR_NO_TOKEN){
                reusable=false
                result.data=nil
                result.err=errors.Join(result.err,errors.New("FI SACL worker did not prove impersonation cleanup"),err)
            }
        }()
        result.data,result.err=work()
    }()
    result:=<-done
    return result.data,result.err
}

// The token is a private duplicate, not the primary process token. There is
// no enable/read/restore lock and no privilege transition visible to peers.
func enableSACLPrivilege(token windows.Token)error{
    if token==0||token==windows.Token(windows.InvalidHandle){
        return errors.New("invalid FI SACL impersonation token")
    }
    name,err:=syscall.UTF16PtrFromString("SeSecurityPrivilege")
    if err!=nil{return err}
    var privilegeLUID saclLUID
    result,_,callErr:=procSACLLookupPrivilegeValueW.Call(
        0,uintptr(unsafe.Pointer(name)),uintptr(unsafe.Pointer(&privilegeLUID)),
    )
    if result==0{return fmt.Errorf("lookup SeSecurityPrivilege: %w",saclNormalizeCallError(callErr))}
    desired:=saclTokenPrivileges{PrivilegeCount:1,Privileges:[1]saclLUIDAndAttributes{{
        LUID:privilegeLUID,Attributes:saclPrivilegeEnabled,
    }}}
    result,_,callErr=procSACLAdjustTokenPrivileges.Call(
        uintptr(token),0,uintptr(unsafe.Pointer(&desired)),0,0,0,
    )
    runtime.KeepAlive(&desired)
    if result==0{return fmt.Errorf("enable worker SeSecurityPrivilege: %w",saclNormalizeCallError(callErr))}
    if code:=saclWindowsErrorCode(callErr);code!=0{
        return fmt.Errorf("enable worker SeSecurityPrivilege returned Windows error %d: %w",code,saclNormalizeCallError(callErr))
    }
    return nil
}

func readSACLDescriptor(handle syscall.Handle) ([]byte, error) {
	requested := uintptr(saclSecurityInformation)
	var needed uint32
	result, _, callErr := procSACLGetKernelObjectSecurity.Call(
		uintptr(handle),
		requested,
		0,
		0,
		uintptr(unsafe.Pointer(&needed)),
	)
	if result != 0 && needed == 0 {
		return nil, errors.New("GetKernelObjectSecurity(SACL) returned an empty descriptor")
	}
	if needed == 0 {
		return nil, saclWindowsCallError("GetKernelObjectSecurity(SACL,size)", callErr)
	}
	if needed > saclMaximumDescriptorBytes {
		return nil, fmt.Errorf("SACL security descriptor exceeds bounded buffer limit: %d", needed)
	}

	buffer := make([]byte, needed)
	result, _, callErr = procSACLGetKernelObjectSecurity.Call(
		uintptr(handle),
		requested,
		uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(len(buffer)),
		uintptr(unsafe.Pointer(&needed)),
	)
	if result == 0 {
		return nil, saclWindowsCallError("GetKernelObjectSecurity(SACL)", callErr)
	}
	if needed == 0 || int(needed) > len(buffer) {
		return nil, fmt.Errorf("GetKernelObjectSecurity(SACL) returned invalid length %d", needed)
	}
	return append([]byte(nil), buffer[:needed]...), nil
}

func saclNormalizeCallError(err error) error {
	if err == nil {
		return errors.New("Windows call failed without an error code")
	}
	if errno, ok := err.(syscall.Errno); ok && errno == 0 {
		return errors.New("Windows call failed without an error code")
	}
	return err
}

func saclWindowsCallError(operation string, callErr error) error {
	if callErr != nil && callErr != syscall.Errno(0) {
		return fmt.Errorf("%s: %w", operation, callErr)
	}
	return fmt.Errorf("%s failed", operation)
}

func saclWindowsErrorCode(err error) uint32 {
	if err == nil {
		return 0
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return uint32(errno)
	}
	return 0
}
