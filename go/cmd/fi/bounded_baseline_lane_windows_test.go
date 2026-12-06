// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import(
 "context"
 "io"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/rooteval"
)

func TestBoundedBaselineLaneRejectsForeignJournalAndCatalog(t *testing.T){
 state:=t.TempDir()
 spoolDir:=t.TempDir()
 peer:=t.TempDir()
 a:=capturecapacity.Authority{Reserve:func(n uint64)(func(uint64)error,error){return func(uint64)error{return nil},nil},Poison:func()error{t.Fatal("unexpected poison");return nil}}
 var guardCalls int
 ctx:=context.WithValue(context.Background(),boundedBaselineLaneKey{},boundedBaselineLane{state:state,spool:spoolDir,capacity:a,acquireReadGuard:func(context.Context)(io.Closer,error){guardCalls++;return io.NopCloser(strings.NewReader("")),nil}})
 foreign:=filepath.Join(peer,"run")
 if _,err:=openBaselineRunJournal(ctx,foreign,"root","run","start");err==nil{t.Fatal("peer journal admitted")}
 if _,err:=os.Stat(foreign);!os.IsNotExist(err){t.Fatal("foreign journal created")}
 j,err:=openBaselineRunJournal(ctx,filepath.Join(state,"run"),"root","run","start")
 if err!=nil{t.Fatal(err)}
 defer j.Close()
 if guardCalls!=1{t.Fatal("journal did not use exactly one local recovery guard",guardCalls)}
 if dir,err:=baselineJournalSpool(ctx,j);err!=nil||dir!=spoolDir{t.Fatalf("local spool %s %v",dir,err)}
 b:=rooteval.Batch{ManifestPath:filepath.Join(peer,"batch-proof.manifest.json"),ManifestSHA256:strings.Repeat("a",64),DataSHA256:strings.Repeat("b",64),RecordCount:1}
 if _,err:=baselineReleaseMember(spoolDir,b);err==nil{t.Fatal("peer catalog release admitted")}
 b.ManifestPath=filepath.Join(spoolDir,"batch-proof.manifest.json")
 if _,err:=baselineReleaseMember(spoolDir,b);err!=nil{t.Fatal("retired local catalog reference rejected",err)}
}

func TestBoundedBaselineMetadataCapacityAndIsolation(t *testing.T){
 state:=t.TempDir()
 peer:=t.TempDir()
 var reserved,settled uint64
 deny:=true
 a:=capturecapacity.Authority{Reserve:func(n uint64)(func(uint64)error,error){
  if deny{return nil,os.ErrPermission}
  reserved+=n
  return func(actual uint64)error{settled+=actual;return nil},nil
 },Poison:func()error{t.Fatal("unexpected poison");return nil}}
 ctx:=context.WithValue(context.Background(),boundedBaselineLaneKey{},boundedBaselineLane{state:state,spool:t.TempDir(),capacity:a})
 target:=filepath.Join(state,"receipt.json")
 if err:=writeBaselineMetadata(ctx,target,map[string]int{"count":1});err==nil{t.Fatal("capacity denial ignored")}
 if _,err:=os.Stat(target);!os.IsNotExist(err){t.Fatal("denied metadata created")}
 deny=false
 if err:=writeBaselineMetadata(ctx,filepath.Join(peer,"receipt.json"),map[string]int{"count":1});err==nil{t.Fatal("peer metadata admitted")}
 if err:=writeBaselineMetadata(ctx,target,map[string]int{"count":1});err!=nil{t.Fatal(err)}
 info,err:=os.Stat(target)
 if err!=nil||reserved!=uint64(info.Size())||settled!=reserved{t.Fatalf("accounting mismatch: %d %d %v",reserved,settled,err)}
 if err:=writeBaselineMetadata(ctx,target,map[string]int{"count":2});err==nil{t.Fatal("immutable receipt overwritten")}
 if _,err:=baselineStateSpool(ctx,peer);err==nil{t.Fatal("peer spool routing admitted")}
}

func TestBoundedBaselineVolumeCannotCrossProducerOrNativeVolume(t *testing.T){
 ctx:=context.WithValue(context.Background(),boundedBaselineLaneKey{},boundedBaselineLane{producer:ficustody.ServerProducer,volumeGUID:"native-volume-a"})
 if err:=verifyBaselineLaneVolume(ctx,ficustody.ServerProducer,"NATIVE-VOLUME-A");err!=nil{t.Fatal(err)}
 if err:=verifyBaselineLaneVolume(ctx,ficustody.ServerProducer,"native-volume-b");err==nil{t.Fatal("foreign physical volume admitted")}
 if err:=verifyBaselineLaneVolume(ctx,ficustody.GovernedProducer,"native-volume-a");err==nil{t.Fatal("foreign producer admitted")}
 if err:=verifyBaselineLaneVolume(ctx,ficustody.ServerProducer,"");err==nil{t.Fatal("missing native volume admitted")}
}
