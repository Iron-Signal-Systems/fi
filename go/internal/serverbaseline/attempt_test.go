// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package serverbaseline

import (
    "errors"
    "os"
    "path/filepath"
    "strings"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
    "github.com/Iron-Signal-Systems/fi/go/internal/rooteval"
    "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

func testSource(t *testing.T,root string)Source{
    t.Helper()
    identity:=records.VolumeIdentity{MethodVersion:"windows-file-id-info-ntfs/0.1",
        VolumeGUID:`\\?\Volume{11111111-2222-3333-4444-555555555555}\`,VolumeSerial:"88888"}
    scope,err:=usncapture.VolumeCaptureScopeID(identity)
    if err!=nil{t.Fatal(err)}
    return Source{CaptureScopeID:scope,Root:root,VolumeIdentity:identity}
}

func TestInitialServerBaselineResumesExactImmutableVolumeAndRun(t *testing.T){
    state:=t.TempDir()
    root:=filepath.Join(t.TempDir(),"source")
    source:=testSource(t,root)
    first,resumed,err:=OpenInitial(state,source)
    if err!=nil||resumed{t.Fatalf("initial run=%+v resumed=%t err=%v",first,resumed,err)}
    second,resumed,err:=OpenInitial(state,source)
    if err!=nil||!resumed||first!=second{t.Fatalf("resume lost original run: %+v %+v %t %v",first,second,resumed,err)}
    changed:=source
    changed.Root=filepath.Join(t.TempDir(),"other")
    if _,_,err:=OpenInitial(state,changed);err==nil{
        t.Fatal("same volume source silently rebound original baseline to different root")
    }
    changed=source
    changed.VolumeIdentity.VolumeSerial="77777"
    if _,_,err:=OpenInitial(state,changed);err==nil{
        t.Fatal("volume identity drift was accepted for original baseline")
    }
}

func TestServerBaselineDoesNotCompleteWithOutstandingTasks(t *testing.T){
    state:=t.TempDir()
    source:=testSource(t,filepath.Join(t.TempDir(),"data"))
    attempt,_,err:=OpenInitial(state,source)
    if err!=nil{t.Fatal(err)}
    runDir,err:=RunDir(state,attempt)
    if err!=nil{t.Fatal(err)}
    journal,err:=rooteval.Open(runDir,source.Root,attempt.RunID,attempt.StartedUTC)
    if err!=nil{t.Fatal(err)}
    defer journal.Close()
    if _,err:=Seal(state,attempt,journal);err==nil{
        t.Fatal("unprocessed task queue produced false complete receipt")
    }
}

func finishOne(t *testing.T,journal *rooteval.Journal,counts rooteval.Counters){
    t.Helper()
    _,next,ok,err:=journal.Next()
    if err!=nil||!ok{t.Fatalf("root task missing: %v",err)}
    digest:=strings.Repeat("a",64)
    batch:=rooteval.Batch{ManifestPath:"batch.manifest.json",
        ManifestSHA256:digest,DataSHA256:digest,RecordCount:1}
    if err:=journal.Commit(next,counts,[]rooteval.Batch{batch});err!=nil{t.Fatal(err)}
}

func TestServerBaselinePartialReceiptIsImmutableAndNeverAutoRepeated(t *testing.T){
    state:=t.TempDir()
    source:=testSource(t,filepath.Join(t.TempDir(),"data"))
    attempt,_,err:=OpenInitial(state,source)
    if err!=nil{t.Fatal(err)}
    dir,err:=RunDir(state,attempt)
    if err!=nil{t.Fatal(err)}
    journal,err:=rooteval.Open(dir,source.Root,attempt.RunID,attempt.StartedUTC)
    if err!=nil{t.Fatal(err)}
    defer journal.Close()
    finishOne(t,journal,rooteval.Counters{Entries:1,FileObservations:1,IncompleteObservations:1})
    receipt,err:=Seal(state,attempt,journal)
    if err!=nil{t.Fatal(err)}
    if receipt.IncompleteObservations!=1{t.Fatal("partial NTFS evidence count missing from receipt")}
    if receipt.Outcome!="Partial"||receipt.NotPointInTimeSnapshot!=true{
        t.Fatalf("partial coverage was overstated: %+v",receipt)
    }
    evidence,localReceipt,verifyErr:=VerifySealedReceipt(state,attempt)
    if verifyErr!=nil||evidence.Outcome!="Partial"||localReceipt==""{
      t.Fatalf("partial sealed receipt was not verifiable or misreported: %+v %s %v",evidence,localReceipt,verifyErr)
    }
    hash,err:=ReceiptSHA256(state,attempt)
    if err!=nil||!strings.HasPrefix(hash,"sha256:"){t.Fatalf("receipt hash=%q err=%v",hash,err)}
    if _,err:=Seal(state,attempt,journal);!errors.Is(err,os.ErrExist){
        t.Fatalf("immutable partial receipt was silently replaced: %v",err)
    }
    if _,_,err:=OpenInitial(state,source);!errors.Is(err,ErrAlreadySealed){
        t.Fatalf("partial initial run was automatically restarted: %v",err)
    }
    another,err:=BeginReevaluation(state,source)
    if err!=nil{t.Fatal(err)}
    if another.RunID==attempt.RunID||another.Mode!="ExplicitReevaluation"{
        t.Fatal("explicit re-evaluation reused original source run identity")
    }
}

func TestServerBaselineCompleteRequiresVerifiedCatalogAndMatchedMarker(t *testing.T){
    state:=t.TempDir()
    source:=testSource(t,filepath.Join(t.TempDir(),"data"))
    attempt,_,err:=OpenInitial(state,source)
    if err!=nil{t.Fatal(err)}
    dir,err:=RunDir(state,attempt)
    if err!=nil{t.Fatal(err)}
    journal,err:=rooteval.Open(dir,source.Root,attempt.RunID,attempt.StartedUTC)
    if err!=nil{t.Fatal(err)}
    defer journal.Close()
    finishOne(t,journal,rooteval.Counters{Entries:1,FileObservations:1})
    fake:=attempt
    fake.StartedUTC="2024-01-01T00:00:00Z"
    if _,err:=Seal(state,fake,journal);err==nil{
        t.Fatal("mutated run marker was allowed to complete")
    }
    receipt,err:=Seal(state,attempt,journal)
    if err!=nil{t.Fatal(err)}
    persisted,sha,verifyErr:=VerifySealedReceipt(state,attempt)
    if verifyErr!=nil||persisted.Outcome!="TraversalCompleted"||sha==""{
        t.Fatalf("complete sealed baseline did not reverify: %s %v",sha,verifyErr)
    }
    if receipt.Outcome!="TraversalCompleted"||receipt.VerifiedBatches!=1||
        receipt.FileObservations!=1 || receipt.ManifestCatalogSHA256==""{
        t.Fatalf("committed proof was not retained: %+v",receipt)
    }
}


func TestServerBaselineDelegationIsNotCollectionFailure(t *testing.T){
 state:=t.TempDir()
 source:=testSource(t,filepath.Join(t.TempDir(),"data"))
 attempt,_,err:=OpenInitial(state,source)
 if err!=nil{t.Fatal(err)}
 dir,err:=RunDir(state,attempt)
 if err!=nil{t.Fatal(err)}
 journal,err:=rooteval.Open(dir,source.Root,attempt.RunID,attempt.StartedUTC)
 if err!=nil{t.Fatal(err)}
 defer journal.Close()
 finishOne(t,journal,rooteval.Counters{Entries:2,FileObservations:1,DelegatedNamespaces:1})
 receipt,err:=Seal(state,attempt,journal)
 if err!=nil{t.Fatal(err)}
 if receipt.Version!=DelegatedReceiptVersion||receipt.DelegatedNamespaces!=1||receipt.CollectionErrors!=0||receipt.Outcome!="TraversalCompleted"{
  t.Fatalf("delegation conflated with a collection failure: %+v",receipt)
 }
 verified,_,err:=VerifySealedReceipt(state,attempt)
 if err!=nil||verified!=receipt{t.Fatalf("delegated receipt lost durable count: %+v %v",verified,err)}
}


func TestAccountedServerAttemptAndReceiptAdmission(t *testing.T){
 state:=t.TempDir()
 source:=testSource(t,filepath.Join(t.TempDir(),"source"))
 denied:=errors.New("capacity denied")
 deny:=true
 var charged uint64
 a:=capturecapacity.Authority{Reserve:func(n uint64)(func(uint64)error,error){
  if deny{return nil,denied}
  return func(growth uint64)error{if growth!=n{t.Fatal("wrong immutable charge")};charged+=growth;return nil},nil
 },Poison:func()error{t.Fatal("ordinary denial poisoned");return nil}}
 if _,_,err:=OpenInitialAccounted(state,source,a);!errors.Is(err,denied){t.Fatal(err)}
 dir,err:=SourceStateDir(state,source);if err!=nil{t.Fatal(err)}
 if _,err:=os.Stat(filepath.Join(dir,"initial.started.json"));!errors.Is(err,os.ErrNotExist){t.Fatal("denied attempt persisted")}
 deny=false
 attempt,_,err:=OpenInitialAccounted(state,source,a);if err!=nil{t.Fatal(err)}
 before:=charged
 if got,resumed,err:=OpenInitialAccounted(state,source,a);err!=nil||!resumed||got!=attempt||charged!=before{t.Fatal("immutable resume recharged")}
 run,err:=RunDir(state,attempt);if err!=nil{t.Fatal(err)}
 j,err:=rooteval.Open(run,source.Root,attempt.RunID,attempt.StartedUTC);if err!=nil{t.Fatal(err)}
 defer j.Close()
 finishOne(t,j,rooteval.Counters{Entries:1,FileObservations:1})
 deny=true
 if _,err:=SealAccounted(state,attempt,j,a);!errors.Is(err,denied){t.Fatal(err)}
 if _,err:=os.Stat(filepath.Join(dir,"run-"+attempt.RunID+".json"));!errors.Is(err,os.ErrNotExist){t.Fatal("denied completion persisted")}
 deny=false
 if _,err:=SealAccounted(state,attempt,j,a);err!=nil{t.Fatal(err)}
 if charged<=before{t.Fatal("completion was not charged")}
 if _,_,err:=VerifySealedReceipt(state,attempt);err!=nil{t.Fatal(err)}
 // A sealed run must never truncate a contradictory journal during inspection.
 file:=filepath.Join(run,"tasks-00000000000000000000.jsonl")
 f,err:=os.OpenFile(file,os.O_WRONLY|os.O_APPEND,0600);if err!=nil{t.Fatal(err)}
 if _,err:=f.WriteString("unexpected suffix");err!=nil{t.Fatal(err)}
 if err:=f.Close();err!=nil{t.Fatal(err)}
 prior,err:=os.Stat(file);if err!=nil{t.Fatal(err)}
 if _,_,err:=VerifySealedReceipt(state,attempt);err==nil{t.Fatal("contradictory sealed run accepted")}
 after,err:=os.Stat(file);if err!=nil||after.Size()!=prior.Size(){t.Fatal("sealed verifier mutated journal")}
}
