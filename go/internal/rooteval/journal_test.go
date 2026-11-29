// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package rooteval

import(
 "os"
 "path/filepath"
 "testing"
)
func TestResumeNeverMovesCaptureAndNeverForgetsCommittedTasks(t *testing.T){
 dir:=t.TempDir()
 root:="G:\\FI-Test"
 j,err:=Open(dir,root,"run-1","2026-11-29T11:00:00Z")
 if err!=nil{t.Fatal(err)}
 path,next,ok,err:=j.Next()
 if err!=nil||!ok||path!=root{t.Fatalf("initial queue: %q %t %v",path,ok,err)}
 if err:=j.AppendChild(root+"\\a.txt");err!=nil{t.Fatal(err)}
 if err:=j.AppendChild(root+"\\b.txt");err!=nil{t.Fatal(err)}
 if err:=j.Commit(next,Counters{Entries:1,FileObservations:1},nil);err!=nil{t.Fatal(err)}
 if err:=j.Close();err!=nil{t.Fatal(err)}
 // A reboot resumes at the first UNCOMMITTED child, without replaying root.
 j,err=Open(dir,root,"run-1","2026-11-29T11:00:00Z")
 if err!=nil{t.Fatal(err)}
 path,next,ok,err=j.Next()
 if err!=nil||!ok||path!=root+"\\a.txt"{t.Fatalf("resume: %q %t %v",path,ok,err)}
 if err:=j.Close();err!=nil{t.Fatal(err)}
}
func TestCrashDiscardsOnlyUncommittedTaskStaging(t *testing.T){
 dir:=t.TempDir()
 j,err:=Open(dir,"G:\\A","run","date")
 if err!=nil{t.Fatal(err)}
 if err:=j.AppendChild("G:\\A\\uncommitted.txt");err!=nil{t.Fatal(err)}
 if err:=j.Close();err!=nil{t.Fatal(err)}
 j,err=Open(dir,"G:\\A","run","date")
 if err!=nil{t.Fatal(err)}
 info,err:=os.Stat(filepath.Join(dir,"tasks.jsonl"))
 if err!=nil{t.Fatal(err)}
 if info.Size()!=j.Status().Tail{t.Fatal("uncommitted queue bytes not isolated")}
 _,next,ok,err:=j.Next()
 if err!=nil||!ok{t.Fatal(err)}
 if err:=j.Commit(next,Counters{Entries:1},nil);err!=nil{t.Fatal(err)}
 _,_,ok,err=j.Next()
 if err!=nil||ok{t.Fatalf("uncommitted task was treated as committed: %t %v",ok,err)}
 _=j.Close()
}
func TestCheckpointRejectsTruncationAndFalseIdentity(t *testing.T){
 dir:=t.TempDir()
 j,err:=Open(dir,"G:\\A","run","date")
 if err!=nil{t.Fatal(err)}
 if err:=j.Close();err!=nil{t.Fatal(err)}
 if _,err:=Open(dir,"G:\\B","run","date");err==nil{t.Fatal("cross-root reuse accepted")}
 if err:=os.Truncate(filepath.Join(dir,"tasks.jsonl"),0);err!=nil{t.Fatal(err)}
 if _,err:=Open(dir,"G:\\A","run","date");err==nil{t.Fatal("missing durable queue accepted")}
}
