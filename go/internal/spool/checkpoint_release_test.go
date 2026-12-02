// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package spool

import (
 "os"
 "path/filepath"
 "strings"
 "testing"
)
func TestCheckpointReleaseExactGroupAndReplay(t *testing.T){
 dir:=t.TempDir()
 a:=ReleasedBatch{BatchID:"one",ManifestSHA256:strings.Repeat("a",64),DataSHA256:strings.Repeat("b",64),RecordCount:1}
 b:=a;b.BatchID="two"
 if m,err:=ReadCheckpointReleases(dir);err!=nil||len(m)!=0{t.Fatal("uncommitted release visible")}
 if err:=os.WriteFile(filepath.Join(dir,".release-open-interrupted"),[]byte("partial"),0600);err!=nil{t.Fatal(err)}
 if err:=PublishCheckpointRelease(dir,[]ReleasedBatch{a,b});err!=nil{t.Fatal(err)}
 if err:=PublishCheckpointRelease(dir,[]ReleasedBatch{b,a});err!=nil{t.Fatal(err)}
 files,err:=filepath.Glob(filepath.Join(dir,"release-*.json"))
 if err!=nil||len(files)!=1{t.Fatalf("duplicate group: %v %v",files,err)}
 m,err:=ReadCheckpointReleases(dir)
 if err!=nil||len(m)!=2||m["one"]!=a||m["two"]!=b{t.Fatalf("release mismatch: %+v %v",m,err)}
 if err:=PublishCheckpointRelease(dir,[]ReleasedBatch{a,a});err==nil{t.Fatal("duplicate batch allowed")}
 conflict:=a;conflict.RecordCount++
 if err:=PublishCheckpointRelease(dir,[]ReleasedBatch{conflict});err!=nil{t.Fatal(err)}
 if _,err:=ReadCheckpointReleases(dir);err==nil{t.Fatal("conflicting release accepted")}
 if err:=os.WriteFile(files[0],[]byte("{}"),0600);err!=nil{t.Fatal(err)}
 if _,err:=ReadCheckpointReleases(dir);err==nil{t.Fatal("tampered release accepted")}
}
