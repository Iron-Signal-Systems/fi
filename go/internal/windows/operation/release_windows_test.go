// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package operation

import (
 "errors"
 "path/filepath"
 "strings"
 "testing"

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
