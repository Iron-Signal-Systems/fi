// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package usncapture

import (
 "errors"
 "os"
 "path/filepath"
 "testing"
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
