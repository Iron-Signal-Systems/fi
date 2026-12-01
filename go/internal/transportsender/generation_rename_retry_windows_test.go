// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package transportsender

import (
    "errors"
    "os"
    "path/filepath"
    "strings"
    "syscall"
    "testing"
    "time"
)

func TestGenerationWriteThroughMoveRetriesTransientSharingOnly(t *testing.T){
    attempted:=0
    err:=retryGenerationWriteThroughMove(func()error{
        attempted++
        if attempted<4{return syscall.Errno(32)}
        return nil
    },time.Second,time.Millisecond)
    if err!=nil||attempted!=4{
        t.Fatalf("shared generation directory was not retried safely: attempts=%d err=%v",attempted,err)
    }
}

func TestGenerationWriteThroughMoveRejectsPermanentAccessDenied(t *testing.T){
    attempted:=0
    err:=retryGenerationWriteThroughMove(func()error{
        attempted++
        return syscall.Errno(5)
    },time.Second,time.Millisecond)
    if !errors.Is(err,syscall.Errno(5))||attempted!=1{
        t.Fatalf("ACL permission failure must remain terminal: attempts=%d err=%v",attempted,err)
    }
}

func TestGenerationWriteThroughMoveSharingRetryIsBounded(t *testing.T){
    attempted:=0
    started:=time.Now()
    err:=retryGenerationWriteThroughMove(func()error{
        attempted++
        return syscall.Errno(32)
    },40*time.Millisecond,time.Millisecond)
    if !errors.Is(err,syscall.Errno(32))||attempted<2{
        t.Fatalf("persistent sharing violation did not fail closed: attempts=%d err=%v",attempted,err)
    }
    if time.Since(started)>time.Second{
        t.Fatalf("persistent sharing violation exceeded bounded window")
    }
    if !strings.Contains(err.Error(),"sharing violation persisted"){
        t.Fatalf("sharing error lacked cause: %v",err)
    }
}

func TestGenerationRolloverSurvivesTemporaryWindowsOpenDirectoryHandle(t *testing.T){
    root:=t.TempDir()
    spoolDir:=filepath.Join(root,"spool")
    if err:=os.Mkdir(spoolDir,0700);err!=nil{t.Fatal(err)}
    for _,name:=range []string{"batch-open-handle.jsonl","batch-open-handle.manifest.json"}{
        if err:=os.WriteFile(filepath.Join(spoolDir,name),[]byte("{}\n"),0600);err!=nil{t.Fatal(err)}
    }

    // Win32 holds a directory handle without FILE_SHARE_DELETE. This is an
    // ordinary short-lived Windows directory reader, independent of FI's
    // cross-process publication lock.
    pointer,err:=syscall.UTF16PtrFromString(spoolDir)
    if err!=nil{t.Fatal(err)}
    const fileFlagBackupSemantics=0x02000000
    const fileShareRead=1
    const fileShareWrite=2
    handle,err:=syscall.CreateFile(pointer,syscall.GENERIC_READ,
        fileShareRead|fileShareWrite,nil,syscall.OPEN_EXISTING,
        fileFlagBackupSemantics,0)
    if err!=nil{t.Fatal(err)}
    closed:=make(chan struct{})
    go func(){
        time.Sleep(150*time.Millisecond)
        _=syscall.CloseHandle(handle)
        close(closed)
    }()
    raw,found,err:=RolloverPublishedSpool(spoolDir)
    <-closed
    if err!=nil{t.Fatalf("short-lived Windows directory reader killed rollover: %v",err)}
    if !found{t.Fatal("no generation frozen")}
    for _,name:=range []string{"batch-open-handle.jsonl","batch-open-handle.manifest.json"}{
        if _,err:=os.Stat(filepath.Join(raw.GenerationDir,name));err!=nil{
            t.Fatalf("frozen generation lost evidence %q: %v",name,err)
        }
    }
    entries,err:=os.ReadDir(spoolDir)
    if err!=nil||len(entries)!=0{
        t.Fatalf("active spool not replaced with an empty directory: %d entries, %v",len(entries),err)
    }
}
