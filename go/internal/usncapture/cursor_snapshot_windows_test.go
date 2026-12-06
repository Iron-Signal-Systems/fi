// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package usncapture

import (
 "errors"
 "os"
 "path/filepath"
 "testing"
 "strconv"
 "strings"
 "sync"
 "time"

 "golang.org/x/sys/windows"
)

func TestCursorSnapshotRetriesTransientSharingDenial(t *testing.T){
 path:=filepath.Join(t.TempDir(),captureName)
 want:=exampleAnchor()
 if err:=atomicWrite(path,mustJSON(want));err!=nil{t.Fatal(err)}
 p,err:=windows.UTF16PtrFromString(path)
 if err!=nil{t.Fatal(err)}
 h,err:=windows.CreateFile(p,windows.GENERIC_READ,0,nil,windows.OPEN_EXISTING,windows.FILE_ATTRIBUTE_NORMAL,0)
 if err!=nil{t.Fatal(err)}
 closed:=make(chan error,1)
 go func(){time.Sleep(20*time.Millisecond);closed<-windows.CloseHandle(h)}()
 got,err:=readCursor(path)
 if e:=<-closed;e!=nil{t.Fatal(e)}
 if err!=nil||got!=want{t.Fatalf("snapshot did not recover: %+v %v",got,err)}
}

func TestCursorSnapshotDoesNotHideMissingOrCorruptCheckpoint(t *testing.T){
 path:=filepath.Join(t.TempDir(),captureName)
 if _,err:=readCursor(path);!errors.Is(err,os.ErrNotExist){t.Fatalf("missing cursor: %v",err)}
 if err:=os.WriteFile(path,[]byte("invalid"),0600);err!=nil{t.Fatal(err)}
 if _,err:=readCursor(path);err==nil{t.Fatal("accepted corrupt cursor")}
}

func TestCursorCommitSurvivesOpenPreviousCheckpoint(t *testing.T) {
 for _,share := range []uint32{windows.FILE_SHARE_READ,windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE} {
  t.Run(strconv.FormatUint(uint64(share),10),func(t *testing.T){
   path:=filepath.Join(t.TempDir(),captureName)
   old:=exampleAnchor()
   if err:=atomicWrite(path,mustJSON(old));err!=nil{t.Fatal(err)}
   next:=old
   n,err:=strconv.ParseUint(old.NextUSN,10,64)
   if err!=nil{t.Fatal(err)}
   next.NextUSN=strconv.FormatUint(n+8,10)
   p,err:=windows.UTF16PtrFromString(path)
   if err!=nil{t.Fatal(err)}
   h,err:=windows.CreateFile(p,windows.GENERIC_READ,share,nil,windows.OPEN_EXISTING,windows.FILE_ATTRIBUTE_NORMAL,0)
   if err!=nil{t.Fatal(err)}
   closed:=make(chan error,1)
   go func(){time.Sleep(50*time.Millisecond);closed<-windows.CloseHandle(h)}()
   err=atomicWrite(path,mustJSON(next))
   if e:=<-closed;e!=nil{t.Fatal(e)}
   if err!=nil{t.Fatalf("cursor commit failed during transient reader: %v",err)}
   got,err:=readCursor(path)
   if err!=nil||got!=next{t.Fatalf("cursor did not advance exactly: %+v %v",got,err)}
  })
 }
}

func TestCursorCommitRetryPreservesPermanentDenial(t *testing.T){
 attempts:=0
 err:=retryCursorCommit(func()error{attempts++;return windows.ERROR_ACCESS_DENIED},25*time.Millisecond,time.Millisecond)
 if !errors.Is(err,windows.ERROR_ACCESS_DENIED)||attempts<2||!strings.Contains(err.Error(),"persisted"){t.Fatalf("denial not retained: %d %v",attempts,err)}
 attempts=0
 err=retryCursorCommit(func()error{attempts++;return windows.ERROR_INVALID_PARAMETER},25*time.Millisecond,time.Millisecond)
 if !errors.Is(err,windows.ERROR_INVALID_PARAMETER)||attempts!=1{t.Fatalf("unrelated error retried: %d %v",attempts,err)}
}

func TestOwnedCursorBoundarySeparatesReadersAndReplacement(t *testing.T) {
 dir:=t.TempDir()
 owner,err:=AcquireCaptureOwner(dir)
 if err!=nil{t.Fatal(err)}
 defer owner.Close()
 path:=filepath.Join(dir,captureName)
 old:=exampleAnchor()
 if err:=atomicWrite(path,mustJSON(old));err!=nil{t.Fatal(err)}
 unlock,err:=lockSourceCursorBoundary(path,false)
 if err!=nil{t.Fatal(err)}
 next:=old
 n,err:=strconv.ParseUint(old.NextUSN,10,64)
 if err!=nil{unlock();t.Fatal(err)}
 next.NextUSN=strconv.FormatUint(n+8,10)
 done:=make(chan error,1)
 go func(){done<-atomicWrite(path,mustJSON(next))}()
 select {
 case err:=<-done:unlock();t.Fatalf("replacement crossed shared boundary: %v",err)
 case <-time.After(50*time.Millisecond):
 }
 unlock()
 if err:=<-done;err!=nil{t.Fatal(err)}
 got,err:=readCursor(path)
 if err!=nil||got!=next{t.Fatalf("wrong replacement: %+v %v",got,err)}
}

func TestOwnedCursorBoundarySustainedConcurrentReaders(t *testing.T){
 dir:=t.TempDir()
 owner,err:=AcquireCaptureOwner(dir)
 if err!=nil{t.Fatal(err)}
 defer owner.Close()
 path:=filepath.Join(dir,captureName)
 anchor:=exampleAnchor()
 if err:=atomicWrite(path,mustJSON(anchor));err!=nil{t.Fatal(err)}
 first,err:=strconv.ParseUint(anchor.NextUSN,10,64)
 if err!=nil{t.Fatal(err)}
 const count=100
 done:=make(chan struct{})
 var wg sync.WaitGroup
 for i:=0;i<4;i++{
  wg.Add(1)
  go func(){
   defer wg.Done()
   last:=first
   for {
    select{case <-done:return;default:}
    got,err:=readCursor(path)
    if err!=nil{t.Error(err);return}
    n,err:=strconv.ParseUint(got.NextUSN,10,64)
    if err!=nil||n<last||n>first+count*8||!sameIdentity(anchor,got){t.Errorf("invalid cursor %v %v",got,err);return}
    last=n
    time.Sleep(time.Millisecond)
   }
  }()
 }
 var writeErr error
 for i:=1;i<=count;i++{
  next:=anchor;next.NextUSN=strconv.FormatUint(first+uint64(i)*8,10)
  if writeErr=atomicWrite(path,mustJSON(next));writeErr!=nil{break}
 }
 close(done);wg.Wait()
 if writeErr!=nil{t.Fatal(writeErr)}
 got,err:=readCursor(path)
 if err!=nil||got.NextUSN!=strconv.FormatUint(first+count*8,10){t.Fatalf("final cursor: %+v %v",got,err)}
}
