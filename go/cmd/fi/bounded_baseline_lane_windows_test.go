// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import(
 "context"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
 "github.com/Iron-Signal-Systems/fi/go/internal/rooteval"
)

func TestBoundedBaselineLaneRejectsForeignJournalAndCatalog(t *testing.T){
 state:=t.TempDir()
 spoolDir:=t.TempDir()
 peer:=t.TempDir()
 a:=capturecapacity.Authority{Reserve:func(n uint64)(func(uint64)error,error){return func(uint64)error{return nil},nil},Poison:func()error{t.Fatal("unexpected poison");return nil}}
 ctx:=context.WithValue(context.Background(),boundedBaselineLaneKey{},boundedBaselineLane{state:state,spool:spoolDir,capacity:a})
 foreign:=filepath.Join(peer,"run")
 if _,err:=openBaselineRunJournal(ctx,foreign,"root","run","start");err==nil{t.Fatal("peer journal admitted")}
 if _,err:=os.Stat(foreign);!os.IsNotExist(err){t.Fatal("foreign journal created")}
 j,err:=openBaselineRunJournal(ctx,filepath.Join(state,"run"),"root","run","start")
 if err!=nil{t.Fatal(err)}
 defer j.Close()
 if dir,err:=baselineJournalSpool(ctx,j);err!=nil||dir!=spoolDir{t.Fatalf("local spool %s %v",dir,err)}
 b:=rooteval.Batch{ManifestPath:filepath.Join(peer,"batch-proof.manifest.json"),ManifestSHA256:strings.Repeat("a",64),DataSHA256:strings.Repeat("b",64),RecordCount:1}
 if _,err:=baselineReleaseMember(spoolDir,b);err==nil{t.Fatal("peer catalog release admitted")}
 b.ManifestPath=filepath.Join(spoolDir,"batch-proof.manifest.json")
 if _,err:=baselineReleaseMember(spoolDir,b);err!=nil{t.Fatal("retired local catalog reference rejected",err)}
}
