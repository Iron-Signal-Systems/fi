// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package usnraw

import (
    "encoding/binary"
    "errors"
    "fmt"
    "os"
    "path/filepath"
    "syscall"
    "testing"
    "time"
    "unsafe"

    "golang.org/x/sys/windows"
)

func TestReadSACLRejectsFileReferenceAbove48Bits(t *testing.T) {
	_, err := ReadSACL(`C:\FI-Lab`, 1<<48, 2)
	if err == nil {
		t.Fatal("expected oversized file-reference rejection")
	}
}

func TestEnableSACLPrivilegeRejectsInvalidToken(t *testing.T) {
    if err:=enableSACLPrivilege(0);err==nil{t.Fatal("expected invalid token rejection")}
}

func TestSACLWindowsErrorCode(t *testing.T) {
	if got := saclWindowsErrorCode(syscall.Errno(1300)); got != 1300 {
		t.Fatalf("error code = %d, want 1300", got)
	}
	if got := saclWindowsErrorCode(nil); got != 0 {
		t.Fatalf("nil error code = %d, want 0", got)
	}
}

func tokenIdentityForSACLTest(token windows.Token)(uint64,error){
    // TOKEN_STATISTICS begins with the unique TokenId LUID.
    var buf [256]byte
    var n uint32
    if err:=windows.GetTokenInformation(token,windows.TokenStatistics,&buf[0],uint32(len(buf)),&n);err!=nil{return 0,err}
    if n<8{return 0,errors.New("truncated token statistics")}
    return binary.LittleEndian.Uint64(buf[:8]),nil
}

func TestSACLWorkerTokensAreIndependentAndConcurrent(t *testing.T){
    var primary windows.Token
    if err:=windows.OpenProcessToken(windows.CurrentProcess(),windows.TOKEN_QUERY,&primary);err!=nil{t.Fatal(err)}
    defer primary.Close()
    primaryID,err:=tokenIdentityForSACLTest(primary)
    if err!=nil{t.Fatal(err)}
    type observed struct{ id uint64; tid uint32 }
    entered:=make(chan observed,8)
    release:=make(chan struct{})
    defer func(){select{case <-release:default:close(release)}}()
    finished:=make(chan error,8)
    for i:=0;i<8;i++{
        go func(){
            _,err:=withSACLThreadToken(func(windows.Token)error{return nil},func()([]byte,error){
                var token windows.Token
                if err:=windows.OpenThreadToken(windows.CurrentThread(),windows.TOKEN_QUERY,true,&token);err!=nil{return nil,err}
                id,err:=tokenIdentityForSACLTest(token)
                closeErr:=token.Close()
                if err!=nil||closeErr!=nil{return nil,errors.Join(err,closeErr)}
                entered<-observed{id,windows.GetCurrentThreadId()}
                <-release
                return []byte("completed"),nil
            })
            finished<-err
        }()
    }
    ids:=map[uint64]bool{}
    tids:=map[uint32]bool{}
    timeout:=time.NewTimer(10*time.Second)
    defer timeout.Stop()
    for i:=0;i<8;i++{
        select{
        case seen:=<-entered:
            if seen.id==primaryID||ids[seen.id]||tids[seen.tid]{
                t.Fatal("SACL workers shared a process token, impersonation token or active OS thread")
            }
            ids[seen.id]=true;tids[seen.tid]=true
        case err:=<-finished:t.Fatalf("worker exited before release: %v",err)
        case <-timeout.C:t.Fatal("SACL worker contexts did not overlap")
        }
    }
    close(release)
    for i:=0;i<8;i++{
        select{
        case err:=<-finished:if err!=nil{t.Fatal(err)}
        case <-time.After(10*time.Second):t.Fatal("worker did not clean up")
        }
    }
}

func TestSACLWorkerPreparationFailureNeverRunsPrivilegedWork(t *testing.T){
    rejected:=errors.New("fixture token preparation failed")
    data,err:=withSACLThreadToken(func(windows.Token)error{return rejected},func()([]byte,error){
        return []byte("must never be returned"),nil
    })
    if !errors.Is(err,rejected)||len(data)!=0{t.Fatalf("failed preparation did not withhold evidence: %q %v",data,err)}
}

func securityPrivilegeAttributesForTest(token windows.Token)(uint32,bool,error){
    name,err:=syscall.UTF16PtrFromString("SeSecurityPrivilege")
    if err!=nil{return 0,false,err}
    var luid saclLUID
    ok,_,callErr:=procSACLLookupPrivilegeValueW.Call(0,uintptr(unsafe.Pointer(name)),uintptr(unsafe.Pointer(&luid)))
    if ok==0{return 0,false,saclNormalizeCallError(callErr)}
    var n uint32
    err=windows.GetTokenInformation(token,windows.TokenPrivileges,nil,0,&n)
    if !errors.Is(err,windows.ERROR_INSUFFICIENT_BUFFER)||n<4||n>65536{return 0,false,fmt.Errorf("token privileges size: %d: %v",n,err)}
    buf:=make([]byte,n)
    if err:=windows.GetTokenInformation(token,windows.TokenPrivileges,&buf[0],n,&n);err!=nil{return 0,false,err}
    count:=binary.LittleEndian.Uint32(buf[:4])
    if uint64(count)*12+4>uint64(n){return 0,false,errors.New("invalid token privileges")}
    for i:=uint32(0);i<count;i++{
        pos:=4+i*12
        if binary.LittleEndian.Uint32(buf[pos:pos+4])==luid.LowPart&&int32(binary.LittleEndian.Uint32(buf[pos+4:pos+8]))==luid.HighPart{
            return binary.LittleEndian.Uint32(buf[pos+8:pos+12]),true,nil
        }
    }
    return 0,false,nil
}

func TestSACLWorkerPrivilegeDoesNotMutatePrimaryToken(t *testing.T){
    var primary windows.Token
    if err:=windows.OpenProcessToken(windows.CurrentProcess(),windows.TOKEN_QUERY,&primary);err!=nil{t.Fatal(err)}
    defer primary.Close()
    before,assigned,err:=securityPrivilegeAttributesForTest(primary)
    if err!=nil{t.Fatal(err)}
    if !assigned{
        data,err:=withSACLThreadToken(enableSACLPrivilege,func()([]byte,error){return []byte("unexpected"),nil})
        if !errors.Is(err,saclWindowsErrorNotAllAssigned)||len(data)!=0{t.Fatalf("unassigned privilege accepted: %q %v",data,err)}
        return
    }
    data,err:=withSACLThreadToken(enableSACLPrivilege,func()([]byte,error){
        var token windows.Token
        if err:=windows.OpenThreadToken(windows.CurrentThread(),windows.TOKEN_QUERY,true,&token);err!=nil{return nil,err}
        defer token.Close()
        attrs,present,err:=securityPrivilegeAttributesForTest(token)
        if err!=nil{return nil,err}
        if !present||attrs&saclPrivilegeEnabled==0{return nil,errors.New("worker privilege not enabled")}
        during,present,err:=securityPrivilegeAttributesForTest(primary)
        if err!=nil{return nil,err}
        if !present||during!=before{return nil,errors.New("primary token privilege changed during worker read")}
        return []byte("verified"),nil
    })
    if err!=nil||string(data)!="verified"{t.Fatalf("private privilege test: %q %v",data,err)}
    after,present,err:=securityPrivilegeAttributesForTest(primary)
    if err!=nil||!present||after!=before{t.Fatalf("primary token privilege changed after read: %d %v %v",after,present,err)}
}

func TestConcurrentSACLReadsPreserveContainment(t *testing.T){
    var primary windows.Token
    if err:=windows.OpenProcessToken(windows.CurrentProcess(),windows.TOKEN_QUERY,&primary);err!=nil{t.Fatal(err)}
    defer primary.Close()
    _,assigned,err:=securityPrivilegeAttributesForTest(primary)
    if err!=nil{t.Fatal(err)}
    if !assigned{t.Skip("runner lacks assigned SeSecurityPrivilege")}
    base:=t.TempDir()
    root:=filepath.Join(base,"governed")
    if err:=os.Mkdir(root,0700);err!=nil{t.Fatal(err)}
    inside:=filepath.Join(root,"inside.txt")
    outside:=filepath.Join(base,"outside.txt")
    for _,path:=range []string{inside,outside}{
        if err:=os.WriteFile(path,[]byte("FI SACL fixture"),0600);err!=nil{t.Fatal(err)}
    }
    identity:=func(path string)uint64{
        h,err:=containmentOpenPath(path)
        if err!=nil{t.Fatal(err)}
        defer syscall.CloseHandle(h)
        var info syscall.ByHandleFileInformation
        if err:=syscall.GetFileInformationByHandle(h,&info);err!=nil{t.Fatal(err)}
        return uint64(info.FileIndexHigh)<<32|uint64(info.FileIndexLow)
    }
    inID,outID:=identity(inside),identity(outside)
    results:=make(chan error,8)
    for i:=0;i<8;i++{
        go func(){
            data,err:=ReadSACL(root,inID&((1<<48)-1),uint16(inID>>48))
            if err==nil&&len(data)==0{err=errors.New("empty authorized SACL")}
            if err!=nil{results<-err;return}
            data,err=ReadSACL(root,outID&((1<<48)-1),uint16(outID>>48))
            if !errors.Is(err,syscall.ERROR_ACCESS_DENIED)||len(data)!=0{
                results<-fmt.Errorf("outside SACL was not rejected: bytes=%d err=%v",len(data),err);return
            }
            results<-nil
        }()
    }
    for i:=0;i<8;i++{
        select{
        case err:=<-results:if err!=nil{t.Error(err)}
        case <-time.After(15*time.Second):t.Fatal("concurrent SACL reads did not complete")
        }
    }
}
