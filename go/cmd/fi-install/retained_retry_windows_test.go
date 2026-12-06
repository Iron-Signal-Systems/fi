// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//go:build windows

package main

import(
 "os"
 "path/filepath"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
)

func TestRetainedRetryChecksExactNativeArchiveAndScope(t *testing.T){
 root:=filepath.Join(t.TempDir(),"FI")
 archive:=root+"-retained-20261206T175416Z-4c2a617f3fd85a2c8e14017d"
 if err:=os.Mkdir(archive,0700);err!=nil{t.Fatal(err)}
 native,err:=retainedDirectoryIdentity(archive)
 if err!=nil{t.Fatal(err)}
 item:=config.RetainedDirectory{Path:archive,VolumeSerial:native.VolumeSerial,FileIndex:native.FileIndex}
 if _,err:=validateRetainedRetryInventory([]config.RetainedDirectory{item},[]string{root},nil);err!=nil{t.Fatal(err)}
 wrong:=item;wrong.FileIndex++
 if _,err:=validateRetainedRetryInventory([]config.RetainedDirectory{wrong},[]string{root},nil);err==nil{t.Fatal("wrong native identity admitted")}
 if _,err:=validateRetainedRetryInventory([]config.RetainedDirectory{item},[]string{filepath.Join(filepath.Dir(root),"FI-Work")},nil);err==nil{t.Fatal("foreign archive admitted")}
 if _,err:=validateRetainedRetryInventory([]config.RetainedDirectory{item},[]string{root},[]string{archive});err==nil{t.Fatal("governed overlap admitted")}
}
