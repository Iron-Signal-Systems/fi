// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package rooteval

import (
 "errors"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
)

func TestAccountedJournalReservesTaskAndCheckpointBeforeAllocation(t *testing.T){
 dir:=filepath.Join(t.TempDir(),"run")
 denied:=errors.New("capacity denied")
 deny:=true
 var charged uint64
 a:=capturecapacity.Authority{Reserve:func(n uint64)(func(uint64)error,error){
  if deny{return nil,denied}
  return func(growth uint64)error{if growth>n{t.Fatal("growth exceeded reservation")};charged+=growth;return nil},nil
 },Poison:func()error{t.Fatal("ordinary denial poisoned");return nil}}
 if _,err:=OpenAccounted(dir,"root","run","start",a);!errors.Is(err,denied){t.Fatal(err)}
 if _,err:=os.Stat(dir);!errors.Is(err,os.ErrNotExist){t.Fatal("denied initialization created state")}
 deny=false
 j,err:=OpenAccounted(dir,"root","run","start",a);if err!=nil{t.Fatal(err)}
 defer j.Close()
 initial:=j.Status()
 initialCharge:=charged
 deny=true
 if err:=j.AppendChild("child");!errors.Is(err,denied){t.Fatal(err)}
 if j.pendingTail!=initial.Tail||charged!=initialCharge{t.Fatal("denied task changed state")}
 if err:=j.Commit(initial.Tail,Counters{Entries:1},nil);!errors.Is(err,denied){t.Fatal(err)}
 if j.Status()!=initial{t.Fatal("denied checkpoint advanced")}
 deny=false
 if err:=j.AppendChild("child");err!=nil{t.Fatal(err)}
 if err:=j.Commit(initial.Tail,Counters{Entries:1},nil);err!=nil{t.Fatal(err)}
 if j.Status().Head!=initial.Tail||j.Status().Tail<=initial.Tail||charged<=initialCharge{t.Fatal("accounted checkpoint not committed")}
}


func TestAccountedJournalCatalogAndProgressUseOneAdmission(t *testing.T){
 dir:=filepath.Join(t.TempDir(),"run")
 denied:=errors.New("capacity denied")
 calls,settlements:=0,0
 var ceiling,charged uint64
 a:=capturecapacity.Authority{Reserve:func(n uint64)(func(uint64)error,error){
  calls++
  if ceiling!=0&&n>ceiling{return nil,denied}
  return func(growth uint64)error{
   settlements++
   if growth>n{t.Fatal("growth exceeded reservation")}
   charged+=growth
   return nil
  },nil
 },Poison:func()error{t.Fatal("ordinary denial poisoned");return nil}}
 j,err:=OpenAccounted(dir,"root","run","start",a);if err!=nil{t.Fatal(err)}
 defer j.Close()
 if calls!=1||settlements!=1{t.Fatalf("initialization split admission: %d/%d",calls,settlements)}
 initial:=j.Status()
 batch:=Batch{ManifestPath:"manifest",ManifestSHA256:strings.Repeat("a",64),DataSHA256:strings.Repeat("b",64),RecordCount:1}
 // The catalog alone fits but its complete transaction cannot.
 ceiling=256
 before:=charged
 if err:=j.Commit(initial.Tail,Counters{Entries:1},[]Batch{batch});!errors.Is(err,denied){t.Fatalf("expected combined admission denial: %v",err)}
 if j.Status()!=initial||j.pendingManifestTail!=0||charged!=before||settlements!=1{t.Fatal("denied transaction changed journal")}
 if info,err:=os.Stat(j.ManifestPath());err!=nil||info.Size()!=0{t.Fatal("denied transaction appended catalog",err)}
 ceiling=0
 if err:=j.Commit(initial.Tail,Counters{Entries:1},[]Batch{batch});err!=nil{t.Fatal(err)}
 if calls!=3||settlements!=2||j.Status().BatchCount!=1||j.Status().Head!=initial.Tail{t.Fatalf("commit state: %d/%d %+v",calls,settlements,j.Status())}
 seen:=0
 if err:=j.ForEachBatch(func(got Batch)error{seen++;if got!=batch{t.Fatal("wrong batch")};return nil});err!=nil||seen!=1{t.Fatal("catalog not committed exactly once",err)}
}
