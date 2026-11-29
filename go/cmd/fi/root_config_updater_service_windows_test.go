// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import(
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "os"
 "path/filepath"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/rooteval"
)
func TestRootConfigPublisherRejectsUnobservedAndUnverifiedBaseline(t *testing.T){
 state:=t.TempDir()
 root:="G:\\FI-Test"
 runID:="20261129T112000.000000000Z-cafe"
 start:="2026-11-29T11:20:00Z"
 catalog:=filepath.Join(state,"runs",runID,"manifests.jsonl")
 complete:=verifiedBaselineReceipt{
  Version:rootEvaluationRunVersion,RunID:runID,Root:root,
  Scope:configuredScopeID(root),Started:start,Finished:"2026-11-29T11:20:01Z",
  Outcome:"TraversalCompleted",NotSnapshot:true,Files:2,BatchCount:1,
  CatalogPath:catalog,CatalogSHA256:"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  TaskHead:2,TaskTail:2,
 }
 encode:=func(receipt verifiedBaselineReceipt)[]byte{raw,err:=json.Marshal(receipt);if err!=nil{t.Fatal(err)};return raw}
 if _,err:=validateVerifiedBaselineReceipt(state,root,encode(complete));err!=nil{t.Fatal(err)}
 for _,change:=range []func(*verifiedBaselineReceipt){
  func(v *verifiedBaselineReceipt){v.Outcome="Partial"},
  func(v *verifiedBaselineReceipt){v.Files=0},
  func(v *verifiedBaselineReceipt){v.HashErrors=1},
  func(v *verifiedBaselineReceipt){v.CatalogPath=filepath.Join(t.TempDir(),"outside")},
  func(v *verifiedBaselineReceipt){v.TaskHead=1},
  func(v *verifiedBaselineReceipt){v.RunID="..\\outside"},
  func(v *verifiedBaselineReceipt){v.NotSnapshot=false},
 }{
  item:=complete
  change(&item)
  if _,err:=validateVerifiedBaselineReceipt(state,root,encode(item));err==nil{
   t.Fatalf("unverified baseline receipt accepted: %+v",item)
  }
 }
}
func TestRootConfigPublisherChecksCommittedCatalogBytes(t *testing.T){
 root:="G:\\FI-Test"
 state:=t.TempDir()
 runID:="20261129T112500.000000000Z-beef"
 start:="2026-11-29T11:25:00Z"
 folder:=filepath.Join(state,"runs",runID)
 j,err:=rooteval.Open(folder,root,runID,start)
 if err!=nil{t.Fatal(err)}
 manifest:=filepath.Join(t.TempDir(),"batch.manifest.json")
 if err:=os.WriteFile(manifest,[]byte("{\"kind\":\"test\"}\n"),0600);err!=nil{t.Fatal(err)}
 raw,err:=os.ReadFile(manifest)
 if err!=nil{t.Fatal(err)}
 digest:=sha256.Sum256(raw)
 batch:=rooteval.Batch{
  ManifestPath:manifest,ManifestSHA256:hex.EncodeToString(digest[:]),
  DataSHA256:"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  RecordCount:1,
 }
 _,next,ok,err:=j.Next()
 if err!=nil||!ok{t.Fatal(err)}
 if err:=j.Commit(next,rooteval.Counters{Entries:1,FileObservations:1},[]rooteval.Batch{batch});err!=nil{t.Fatal(err)}
 catalogSHA,err:=j.CatalogSHA256()
 if err!=nil{t.Fatal(err)}
 if err:=j.Close();err!=nil{t.Fatal(err)}
 receipt:=verifiedBaselineReceipt{
  Version:rootEvaluationRunVersion,Root:root,RunID:runID,
  Scope:configuredScopeID(root),Started:start,Finished:"2026-11-29T11:25:01Z",
  Outcome:"TraversalCompleted",NotSnapshot:true,
  Files:1,BatchCount:1,CatalogPath:filepath.Join(folder,"manifests.jsonl"),
  CatalogSHA256:catalogSHA,TaskHead:next,TaskTail:next,
 }
 if err:=verifyCompletedBaselineReceiptCatalog(context.Background(),state,receipt);err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(manifest,[]byte("{\"kind\":\"changed\"}\n"),0600);err!=nil{t.Fatal(err)}
 if err:=verifyCompletedBaselineReceiptCatalog(context.Background(),state,receipt);err==nil{
  t.Fatal("mutated baseline evidence manifest accepted by protected config publisher")
 }
 if err:=os.Remove(manifest);err!=nil{t.Fatal(err)}
 if err:=verifyCompletedBaselineReceiptCatalog(context.Background(),state,receipt);err!=nil{
  t.Fatalf("legitimate sender spool reclamation blocked completed evidence: %v",err)
 }
}
