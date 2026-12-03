// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package operation

import (
 "errors"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func TestOperationReleaseRecoveryPreservesTerminalAndMembership(t *testing.T){
 const scope="supporting-sources"
 journal:=filepath.Join(t.TempDir(),"operations.jsonl")
 started,err:=Start(scope,records.OperationSupportingSourceRefresh)
 if err!=nil{t.Fatal(err)}
 if err:=AppendStarted(journal,started);err!=nil{t.Fatal(err)}
 record,err:=started.Finish(records.OperationComplete,"")
 if err!=nil{t.Fatal(err)}
 member:=spool.ReleasedBatch{BatchID:"supporting-test",ManifestSHA256:strings.Repeat("a",64),DataSHA256:strings.Repeat("b",64),RecordCount:2}
 tx:=releasedOperation{Version:releaseOperationVersion,Finished:record,Members:[]spool.ReleasedBatch{member}}
 if err:=saveReleasedOperation(journal,scope,tx);err!=nil{t.Fatal(err)}
 interrupted:=errors.New("simulated interruption")
 if err:=recoverReleasedOperation(journal,scope,func(m []spool.ReleasedBatch)error{
  entries,e:=ReadAll(journal)
  if e!=nil||len(entries)!=2||entries[1].Event!=JournalFinished{t.Fatal("released before durable terminal")}
  if len(m)!=1||m[0]!=member{t.Fatal("incorrect release membership")}
  return interrupted
 });!errors.Is(err,interrupted){t.Fatalf("expected interruption: %v",err)}
 if err:=recoverReleasedOperation(journal,scope,func(m []spool.ReleasedBatch)error{
  if len(m)!=1||m[0]!=member{t.Fatal("recovery changed membership")};return nil
 });err!=nil{t.Fatal(err)}
 entries,err:=ReadAll(journal)
 if err!=nil||len(entries)!=2{t.Fatal("terminal record duplicated")}
 if err:=recoverReleasedOperation(journal,scope,func([]spool.ReleasedBatch)error{t.Fatal("completed transaction replayed");return nil});err!=nil{t.Fatal(err)}
}

func TestAccountedOperationReleaseDenialAndReplay(t *testing.T){
 const scope="supporting-sources"
 journal:=filepath.Join(t.TempDir(),"operations.jsonl")
 denied:=errors.New("capacity exhausted")
 deny:=true
 var charged uint64
 a:=capturecapacity.Authority{Reserve:func(n uint64)(func(uint64)error,error){
  if deny{return nil,denied}
  return func(actual uint64)error{if actual>n{t.Fatal("settlement exceeds reservation")};charged+=actual;return nil},nil
 },Poison:func()error{t.Fatal("unexpected poison");return nil}}
 started,err:=Start(scope,records.OperationSupportingSourceRefresh)
 if err!=nil{t.Fatal(err)}
 if err:=AppendStartedAccounted(journal,started,a);!errors.Is(err,denied){t.Fatal(err)}
 if _,err:=os.Stat(journal);!os.IsNotExist(err){t.Fatal("denied journal write")}
 deny=false
 if err:=AppendStartedAccounted(journal,started,a);err!=nil{t.Fatal(err)}
 record,err:=started.Finish(records.OperationComplete,"")
 if err!=nil{t.Fatal(err)}
 member:=spool.ReleasedBatch{BatchID:"supporting-test",ManifestSHA256:strings.Repeat("a",64),DataSHA256:strings.Repeat("b",64),RecordCount:2}
 tx:=releasedOperation{Version:releaseOperationVersion,Finished:record,Members:[]spool.ReleasedBatch{member}}
 deny=true
 if err:=saveReleasedOperationWithCapacity(journal,scope,tx,&a);!errors.Is(err,denied){t.Fatal(err)}
 if _,err:=os.Stat(operationReleasePath(journal));!os.IsNotExist(err){t.Fatal("denied marker write")}
 deny=false
 if err:=saveReleasedOperationWithCapacity(journal,scope,tx,&a);err!=nil{t.Fatal(err)}
 marker,err:=os.Stat(operationReleasePath(journal))
 if err!=nil{t.Fatal(err)}
 deny=true
 if err:=recoverReleasedOperationWithCapacity(journal,scope,func([]spool.ReleasedBatch)error{t.Fatal("release before terminal capacity");return nil},&a);!errors.Is(err,denied){t.Fatal(err)}
 deny=false
 if err:=recoverReleasedOperationWithCapacity(journal,scope,func(m []spool.ReleasedBatch)error{
  if len(m)!=1||m[0]!=member{t.Fatal("incorrect membership")}
  return nil
 },&a);err!=nil{t.Fatal(err)}
 info,err:=os.Stat(journal)
 if err!=nil||charged!=uint64(info.Size()+marker.Size()){t.Fatalf("accounted bytes %d: %v",charged,err)}
 before:=charged
 if err:=recoverReleasedOperationWithCapacity(journal,scope,func([]spool.ReleasedBatch)error{t.Fatal("duplicate release");return nil},&a);err!=nil||charged!=before{t.Fatal("replay charged twice")}
}
