// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//go:build windows

package main

import (
 "context"
 "fmt"
 "path/filepath"
 "reflect"
 "strings"
 "testing"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/rooteval"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
)

func TestBaselinePublicationCheckpointsDoNotForceBatchClosure(t *testing.T){
 root:=`G:\FI-Test`
 j,err:=rooteval.Open(filepath.Join(t.TempDir(),"run"),root,"run","start")
 if err!=nil{t.Fatal(err)}
 defer j.Close()
 initial,err:=j.ReadWindow(1)
 if err!=nil||len(initial)!=1{t.Fatalf("root task: %v",err)}
 for i:=0;i<5;i++{if err:=j.AppendChild(fmt.Sprintf("%s\\task-%d",root,i));err!=nil{t.Fatal(err)}}
 if err:=j.Commit(initial[0].Next,rooteval.Counters{Entries:1},nil);err!=nil{t.Fatal(err)}
 dir:=filepath.Join(t.TempDir(),"spool")
 w,err:=spool.NewWriter(dir,3,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
 if err!=nil{t.Fatal(err)}
 defer w.Abandon()
 var released []int
 ctx:=context.WithValue(context.Background(),boundedBaselineLaneKey{},boundedBaselineLane{publication:config.PublicationSettings{BaselineCheckpointEntries:1}})
 p:=&baselinePublication{ctx:ctx,journal:j,dir:dir,writer:w,maxAge:5*time.Minute,gate:func(context.Context)error{return nil},release:func(m []spool.ReleasedBatch)error{
  if j.Status().OpenBatch!=(spool.OpenBatchPrefix{}){return fmt.Errorf("release preceded catalog closure")}
  for _,r:=range m{released=append(released,r.RecordCount)}
  return nil
 }}
 var checkpoints int
 err=streamBaselineJournalWithInterval(p.Context(ctx),j,1,
  func()(baselineTaskObserver,error){return &fixtureBaselineObserver{observe:func(_ context.Context,path string)(ntfs.Observation,error){return ntfs.Observation{ObservedAt:path},nil}},nil},
  func(string)bool{return false},
  func(task baselineQueuedTask,result baselineTaskObservation)(rooteval.Counters,error){
   if err:=p.Append("Fixture","scope",task.Path);err!=nil{return rooteval.Counters{},err}
   if strings.HasSuffix(task.Path,"task-2"){if err:=p.Append("Coverage","scope",task.Path);err!=nil{return rooteval.Counters{},err}}
   return rooteval.Counters{Entries:1,FileObservations:1},nil
  },
  func(c rooteval.Counters)error{
   if err:=p.Commit(c);err!=nil{return err}
   checkpoints++
   if checkpoints<=2&&(j.Status().BatchCount!=0||j.Status().OpenBatch.Records!=checkpoints){return fmt.Errorf("checkpoint prematurely closed batch: %+v",j.Status())}
   return nil
  },time.Hour)
 if err!=nil{t.Fatal(err)}
 if err:=p.Close();err!=nil{t.Fatal(err)}
 if checkpoints!=5||!reflect.DeepEqual(released,[]int{2,3,1}){t.Fatalf("checkpoints=%d released=%v",checkpoints,released)}
 status:=j.Status()
 if status.Entries!=6||status.FileObservations!=5||status.BatchCount!=3||status.OpenBatch!=(spool.OpenBatchPrefix{})||status.Head!=status.Tail{t.Fatalf("final progress: %+v",status)}
}
