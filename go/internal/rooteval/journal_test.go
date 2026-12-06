// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package rooteval

import(
 "os"
 "path/filepath"
 "strings"
 "testing"
)
func TestResumeNeverRepeatsCommittedTasks(t *testing.T){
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
 info,err:=os.Stat(filepath.Join(dir,taskSegmentName(0)))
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
 _=j.Close()
 if _,err:=Open(dir,"G:\\B","run","date");err==nil{t.Fatal("cross-root reuse accepted")}
 if err:=os.Truncate(filepath.Join(dir,taskSegmentName(0)),0);err!=nil{t.Fatal(err)}
 if _,err:=Open(dir,"G:\\A","run","date");err==nil{t.Fatal("missing durable queue accepted")}
}
func TestManifestCatalogIsAppendOnlyAndProgressDoesNotGrow(t *testing.T){
 dir:=t.TempDir()
 j,err:=Open(dir,"G:\\A","run","date")
 if err!=nil{t.Fatal(err)}
 head:=j.Status().Head
 // Bounded progress remains small even with thousands of verified batches.
 for i:=0;i<1000;i++{
  batch:=Batch{ManifestPath:"manifest.json",ManifestSHA256:strings.Repeat("a",64),
   DataSHA256:strings.Repeat("b",64),RecordCount:1}
  if err:=j.Commit(head,Counters{},[]Batch{batch});err!=nil{t.Fatal(err)}
 }
 if j.Status().BatchCount!=1000{t.Fatal("batch count lost")}
 info,err:=os.Stat(filepath.Join(dir,"progress.json"))
 if err!=nil{t.Fatal(err)}
 if info.Size()>4096{t.Fatalf("checkpoint size grew with baseline work: %d",info.Size())}
 seen:=0
 if err:=j.ForEachBatch(func(Batch)error{seen++;return nil});err!=nil{t.Fatal(err)}
 if seen!=1000{t.Fatalf("manifest journal lost batches: %d",seen)}
 before,err:=j.CatalogSHA256()
 if err!=nil||before==""{t.Fatal(err)}
 if err:=j.Close();err!=nil{t.Fatal(err)}
 j,err=Open(dir,"G:\\A","run","date")
 if err!=nil{t.Fatal(err)}
 after,err:=j.CatalogSHA256()
 if err!=nil||after!=before{t.Fatal("manifest digest changed across restart")}
 _=j.Close()
}
func TestInterruptedManifestCatalogAppendCannotInventCommittedBatches(t *testing.T){
 dir:=t.TempDir()
 j,err:=Open(dir,"G:\\A","run","date")
 if err!=nil{t.Fatal(err)}
 _=j.Close()
 f,err:=os.OpenFile(filepath.Join(dir,"manifests.jsonl"),os.O_APPEND|os.O_WRONLY,0600)
 if err!=nil{t.Fatal(err)}
 if _,err:=f.WriteString("{\"fake\":true}\n");err!=nil{t.Fatal(err)}
 _=f.Close()
 j,err=Open(dir,"G:\\A","run","date")
 if err!=nil{t.Fatal(err)}
 if j.Status().BatchCount!=0{t.Fatal("uncommitted manifest claimed as source evidence")}
 info,_:=os.Stat(j.ManifestPath())
 if info.Size()!=0{t.Fatal("uncommitted manifest staging was not isolated")}
 _=j.Close()
}

func TestIncompleteNTFSObservationsAreDurableAcrossResume(t *testing.T){
 dir:=t.TempDir()
 root:=`G:\FI-Test`
 j,err:=Open(dir,root,"incomplete","2026-11-29T15:00:00Z")
 if err!=nil{t.Fatal(err)}
 _,next,ok,err:=j.Next()
 if err!=nil||!ok{t.Fatalf("queue missing: %v",err)}
 if err:=j.Commit(next,Counters{Entries:1,FileObservations:1,IncompleteObservations:1},nil);err!=nil{t.Fatal(err)}
 if err:=j.Close();err!=nil{t.Fatal(err)}
 j,err=Open(dir,root,"incomplete","2026-11-29T15:00:00Z")
 if err!=nil{t.Fatal(err)}
 defer j.Close()
 if j.Status().IncompleteObservations!=1{
   t.Fatalf("incomplete object count lost across crash recovery: %+v",j.Status())
 }
 if err:=j.Commit(j.Status().Head,Counters{IncompleteObservations:-1},nil);err==nil{
   t.Fatal("negative incomplete observation count accepted")
 }
}
