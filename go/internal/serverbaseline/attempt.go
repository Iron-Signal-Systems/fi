// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

// Package serverbaseline owns immutable source/run identity and completion
// evidence for a SERVER-WIDE baseline. It is intentionally not a USN cursor
// and never writes governed-root configuration or capture state.
package serverbaseline

import (
 "crypto/rand"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strings"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/rooteval"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

const AttemptVersion="fi-server-baseline-attempt/1"
const ReceiptVersion="fi-server-baseline-receipt/1"
const DelegatedReceiptVersion="fi-server-baseline-receipt/2"

var ErrAlreadySealed=errors.New("initial server baseline already has immutable completion/partial receipt; explicit reevaluation required")

type Source struct{
    CaptureScopeID string `json:"capture_scope_id"`
    Root string `json:"root"`
    VolumeIdentity records.VolumeIdentity `json:"volume_identity"`
}
type Attempt struct{
    Version string `json:"version"`
    Source Source `json:"source"`
    RunID string `json:"run_id"`
    StartedUTC string `json:"started_utc"`
    Mode string `json:"mode"` // Initial or ExplicitReevaluation
}
type Receipt struct{
    Version string `json:"version"`
    Attempt Attempt `json:"attempt"`
    FinishedUTC string `json:"finished_utc"`
    Outcome string `json:"outcome"` // TraversalCompleted or Partial
    NotPointInTimeSnapshot bool `json:"not_point_in_time_snapshot"`
    FileObservations int64 `json:"file_observations"`
    CollectionErrors int64 `json:"collection_errors"`
    DelegatedNamespaces int64 `json:"delegated_namespaces,omitempty"`
    IncompleteObservations int64 `json:"incomplete_observations"`
    HashErrors int64 `json:"hash_errors"`
    TasksProcessed int64 `json:"tasks_processed"`
    VerifiedBatches int64 `json:"verified_batches"`
    ManifestCatalogSHA256 string `json:"manifest_catalog_sha256"`
    ManifestCatalogPath string `json:"manifest_catalog_path"`
    JournalTaskHead int64 `json:"journal_task_head"`
    JournalTaskTail int64 `json:"journal_task_tail"`
}

func validateSource(source Source)error{
    if source.Root==""||!filepath.IsAbs(source.Root){
        return errors.New("server baseline requires an absolute local volume root")
    }
    scope,err:=usncapture.VolumeCaptureScopeID(source.VolumeIdentity)
    if err!=nil{return fmt.Errorf("invalid server source volume: %w",err)}
    if source.CaptureScopeID!=scope{
        return fmt.Errorf("server baseline source mismatch: %q expected %q",source.CaptureScopeID,scope)
    }
    return nil
}
func validateAttempt(a Attempt,source Source,mode string)error{
    if mode!="Initial" && mode!="ExplicitReevaluation" {return errors.New("unsupported server baseline mode")}
    if a.Version!=AttemptVersion||a.Mode!=mode||
        a.RunID==""||a.StartedUTC==""||
        a.Source.CaptureScopeID!=source.CaptureScopeID||
        a.Source.Root!=source.Root||
        !strings.EqualFold(a.Source.VolumeIdentity.VolumeGUID,source.VolumeIdentity.VolumeGUID)||
        a.Source.VolumeIdentity.VolumeSerial!=source.VolumeIdentity.VolumeSerial||
        a.Source.VolumeIdentity.MethodVersion!=source.VolumeIdentity.MethodVersion {
        return errors.New("server baseline immutable run/volume/root identity changed")
    }
    at,err:=time.Parse(time.RFC3339Nano,a.StartedUTC)
    if err!=nil||!at.Equal(at.UTC()){return errors.New("invalid server baseline UTC start time")}
    return nil
}
func SourceStateDir(stateRoot string,source Source)(string,error){
    if err:=validateSource(source);err!=nil{return "",err}
    if !filepath.IsAbs(stateRoot){return "",errors.New("absolute FI state root required")}
    return filepath.Join(stateRoot,"server-baselines",source.CaptureScopeID),nil
}
func newAttempt(source Source,mode string)(Attempt,error){
    entropy:=make([]byte,12)
    if _,err:=rand.Read(entropy);err!=nil{return Attempt{},err}
    at:=time.Now().UTC()
    return Attempt{Version:AttemptVersion,Source:source,Mode:mode,
        StartedUTC:at.Format(time.RFC3339Nano),
        RunID:at.Format("20060102T150405.000000000Z")+"-"+hex.EncodeToString(entropy)},nil
}
func saveNewJSON(path string,object any)error{
    b,err:=json.Marshal(object)
    if err!=nil{return err}
    file,err:=os.OpenFile(path,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
    if err!=nil{return err}
    if _,err=file.Write(append(b,'\n'));err!=nil{_ =file.Close();return err}
    if err=file.Sync();err!=nil{_ =file.Close();return err}
    return file.Close()
}
func readStrictJSON(path string,out any)error{
    file,err:=os.Open(path)
    if err!=nil{return err}
    defer file.Close()
    decoder:=json.NewDecoder(io.LimitReader(file,1<<20))
    decoder.DisallowUnknownFields()
    if err:=decoder.Decode(out);err!=nil{return err}
    var extra any
    if err:=decoder.Decode(&extra);err!=io.EOF{
        return errors.New("server baseline identity has trailing or invalid content")
    }
    return nil
}
// OpenInitial creates one durable initial attempt OR resumes exactly that
// attempt after restart. A completed initial run must not be restarted:
// callers must check its independently verified immutable receipt.
func OpenInitial(stateRoot string,source Source)(Attempt,bool,error){
 return openInitial(stateRoot,source,nil)
}
func OpenInitialAccounted(stateRoot string,source Source,a capturecapacity.Authority)(Attempt,bool,error){
 if !a.Valid(){return Attempt{},false,capturecapacity.ErrAuthority}
 return openInitial(stateRoot,source,&a)
}
func openInitial(stateRoot string,source Source,a *capturecapacity.Authority)(Attempt,bool,error){
    dir,err:=SourceStateDir(stateRoot,source)
    if err!=nil{return Attempt{},false,err}
    if err:=os.MkdirAll(dir,0700);err!=nil{return Attempt{},false,err}
    path:=filepath.Join(dir,"initial.started.json")
    var prior Attempt
    if err:=readStrictJSON(path,&prior);err==nil{
        if err:=validateAttempt(prior,source,"Initial");err!=nil{return Attempt{},false,err}
        receiptFile:=filepath.Join(dir,"run-"+prior.RunID+".json")
        if _,err:=os.Lstat(receiptFile);err==nil{
            // Even a PARTIAL receipt closes the immutable attempt. Only an
            // explicitly authorized new run can reevaluate this volume.
            return prior,true,ErrAlreadySealed
        }else if !errors.Is(err,os.ErrNotExist){return Attempt{},false,err}
        return prior,true,nil
    }else if !errors.Is(err,os.ErrNotExist){return Attempt{},false,err}
    attempt,err:=newAttempt(source,"Initial")
    if err!=nil{return Attempt{},false,err}
    if err:=saveBaselineJSON(path,attempt,a);err!=nil{return Attempt{},false,err}
    return attempt,false,nil
}
// Explicit re-evaluation is an entirely new immutable attempt; never reset
// the original or repurpose the initial marker.
func BeginReevaluation(stateRoot string,source Source)(Attempt,error){
 return beginReevaluation(stateRoot,source,nil)
}
func BeginReevaluationAccounted(stateRoot string,source Source,a capturecapacity.Authority)(Attempt,error){
 if !a.Valid(){return Attempt{},capturecapacity.ErrAuthority}
 return beginReevaluation(stateRoot,source,&a)
}
func beginReevaluation(stateRoot string,source Source,a *capturecapacity.Authority)(Attempt,error){
    dir,err:=SourceStateDir(stateRoot,source)
    if err!=nil{return Attempt{},err}
    attempt,err:=newAttempt(source,"ExplicitReevaluation")
    if err!=nil{return Attempt{},err}
    path:=filepath.Join(dir,"runs",attempt.RunID)
    if err:=os.MkdirAll(path,0700);err!=nil{return Attempt{},err}
    if err:=saveBaselineJSON(filepath.Join(path,"started.json"),attempt,a);err!=nil{return Attempt{},err}
    return attempt,nil
}
func RunDir(stateRoot string,attempt Attempt)(string,error){
    dir,err:=SourceStateDir(stateRoot,attempt.Source)
    if err!=nil{return "",err}
    if err:=validateAttempt(attempt,attempt.Source,attempt.Mode);err!=nil{return "",err}
    if strings.ContainsAny(attempt.RunID,`/\`)||strings.HasPrefix(attempt.RunID,"."){
        return "",errors.New("invalid baseline run identifier")
    }
    return filepath.Join(dir,"runs",attempt.RunID),nil
}
// Seal only after the source worker has finished publishing VERIFIED FI
// batches and the durable task queue is exhausted. An item-level error is
// always a Partial receipt, never a completeness claim. Receipt is immutable.
func Seal(stateRoot string,attempt Attempt,journal *rooteval.Journal)(Receipt,error){
 return seal(stateRoot,attempt,journal,nil)
}
func SealAccounted(stateRoot string,attempt Attempt,journal *rooteval.Journal,a capturecapacity.Authority)(Receipt,error){
 if !a.Valid(){return Receipt{},capturecapacity.ErrAuthority}
 return seal(stateRoot,attempt,journal,&a)
}
func seal(stateRoot string,attempt Attempt,journal *rooteval.Journal,a *capturecapacity.Authority)(Receipt,error){
    if journal==nil{return Receipt{},errors.New("server baseline journal required")}
    runDir,err:=RunDir(stateRoot,attempt)
    if err!=nil{return Receipt{},err}
    // A forged in-memory run cannot publish a receipt: re-read the durable
    // original attempt before trusting the journal's finished task cursor.
    marker:=filepath.Join(filepath.Dir(filepath.Dir(runDir)),"initial.started.json")
    if attempt.Mode=="ExplicitReevaluation"{marker=filepath.Join(runDir,"started.json")}
    var stored Attempt
    if err:=readStrictJSON(marker,&stored);err!=nil{return Receipt{},fmt.Errorf("read original server baseline attempt: %w",err)}
    if stored!=attempt{return Receipt{},errors.New("server baseline attempted receipt without matching immutable start marker")}
    if filepath.Clean(journal.Dir())!=filepath.Clean(runDir){
        return Receipt{},errors.New("server baseline journal belongs to another run")
    }
    progress:=journal.Status()
    if progress.Root!=attempt.Source.Root||progress.RunID!=attempt.RunID||
        progress.StartedUTC!=attempt.StartedUTC||
        progress.Head!=progress.Tail||progress.OpenBatch!=(spool.OpenBatchPrefix{})||progress.Entries==0{
        return Receipt{},errors.New("server baseline work incomplete or identity mismatch")
    }
    // A catalog hash without validating the committed manifest count is NOT
    // proof of complete batching. ForEachBatch validates catalog structure.
    if err:=journal.ForEachBatch(func(rooteval.Batch)error{return nil});err!=nil{return Receipt{},err}
    digest,err:=journal.CatalogSHA256()
    if err!=nil{return Receipt{},err}
    if len(digest)!=64{return Receipt{},errors.New("invalid server baseline catalog digest")}
    outcome:=rooteval.ServerTraversalOutcome(progress)
    version:=ReceiptVersion
    if progress.DelegatedNamespaces>0{version=DelegatedReceiptVersion}
    receipt:=Receipt{Version:version,Attempt:attempt,
        FinishedUTC:time.Now().UTC().Format(time.RFC3339Nano),
        Outcome:outcome,NotPointInTimeSnapshot:true,
        FileObservations:progress.FileObservations,
        CollectionErrors:progress.CollectionErrors,HashErrors:progress.HashErrors,
        DelegatedNamespaces:progress.DelegatedNamespaces,
        IncompleteObservations:progress.IncompleteObservations,
        TasksProcessed:progress.Entries,VerifiedBatches:progress.BatchCount,
        ManifestCatalogSHA256:digest,ManifestCatalogPath:journal.ManifestPath(),
        JournalTaskHead:progress.Head,JournalTaskTail:progress.Tail,
    }
    dir,err:=SourceStateDir(stateRoot,attempt.Source)
    if err!=nil{return Receipt{},err}
    if err:=saveBaselineJSON(filepath.Join(dir,"run-"+attempt.RunID+".json"),receipt,a);err!=nil{
        return Receipt{},fmt.Errorf("publish immutable server baseline receipt: %w",err)
    }
    return receipt,nil
}
func ReceiptSHA256(stateRoot string,attempt Attempt)(string,error){
    dir,err:=SourceStateDir(stateRoot,attempt.Source)
    if err!=nil{return "",err}
    raw,err:=os.ReadFile(filepath.Join(dir,"run-"+attempt.RunID+".json"))
    if err!=nil{return "",err}
    var receipt Receipt
    if err:=json.Unmarshal(raw,&receipt);err!=nil{return "",err}
    if !validReceiptDelegation(receipt)||receipt.Attempt!=attempt{
        return "",errors.New("server baseline receipt does not match original identity")
    }
    sum:=sha256.Sum256(raw)
    return "sha256:"+hex.EncodeToString(sum[:]),nil
}

// VerifySealedReceipt proves the immutable on-disk receipt against the
// originally committed durable task and manifest catalog, not just the JSON
// file's own hash. A prior partial run must never become silently complete.
func VerifySealedReceipt(stateRoot string,attempt Attempt)(Receipt,string,error){
 var receipt Receipt
 if err:=validateAttempt(attempt,attempt.Source,attempt.Mode);err!=nil{return receipt,"",err}
 runDir,err:=RunDir(stateRoot,attempt)
 if err!=nil{return receipt,"",err}
 dir,err:=SourceStateDir(stateRoot,attempt.Source)
 if err!=nil{return receipt,"",err}
 raw,err:=os.ReadFile(filepath.Join(dir,"run-"+attempt.RunID+".json"))
 if err!=nil{return receipt,"",err}
 if err:=json.Unmarshal(raw,&receipt);err!=nil{return receipt,"",err}
 if !validReceiptDelegation(receipt)||receipt.Attempt!=attempt||
    !receipt.NotPointInTimeSnapshot ||
    receipt.FinishedUTC==""||
    (receipt.Outcome!="Partial"&&receipt.Outcome!="TraversalCompleted")||
    receipt.ManifestCatalogPath!=filepath.Join(runDir,"manifests.jsonl"){
  return receipt,"",errors.New("server baseline receipt identity or evidence reference invalid")
 }
 p,digest,err:=rooteval.InspectCompleted(runDir,attempt.Source.Root,attempt.RunID,attempt.StartedUTC,func(rooteval.Batch)error{return nil})
 if err!=nil{return receipt,"",fmt.Errorf("verify persisted server baseline task journal: %w",err)}
 if p.Head!=p.Tail||p.Head!=receipt.JournalTaskHead||
    p.Tail!=receipt.JournalTaskTail||
    p.Entries!=receipt.TasksProcessed||
    p.FileObservations!=receipt.FileObservations||
    p.IncompleteObservations!=receipt.IncompleteObservations||
    p.CollectionErrors!=receipt.CollectionErrors||
    p.DelegatedNamespaces!=receipt.DelegatedNamespaces||
    p.HashErrors!=receipt.HashErrors||
    p.BatchCount!=receipt.VerifiedBatches||
    rooteval.ServerTraversalOutcome(p)!=receipt.Outcome{
  return receipt,"",errors.New("server baseline sealed receipt contradicts durable observed evidence")
 }
  if digest!=receipt.ManifestCatalogSHA256{
  return receipt,"",errors.New("server baseline manifest catalog changed after receipt sealing")
 }
 sum:=sha256.Sum256(raw)
 return receipt,"sha256:"+hex.EncodeToString(sum[:]),nil
}

// v1 bytes and outcome semantics are immutable. v2 explicitly qualifies
// completion as traversal of the assigned server namespace only.
func validReceiptDelegation(r Receipt)bool{
 if r.DelegatedNamespaces<0||r.DelegatedNamespaces>r.TasksProcessed{return false}
 return r.Version==ReceiptVersion&&r.DelegatedNamespaces==0||r.Version==DelegatedReceiptVersion&&r.DelegatedNamespaces>0
}


func saveBaselineJSON(path string,value any,a *capturecapacity.Authority)error{
 if a==nil{return saveNewJSON(path,value)}
 raw,err:=json.Marshal(value)
 if err!=nil{return err}
 if len(raw)==0||len(raw)>1<<20{return capturecapacity.ErrAuthority}
 return capturecapacity.WriteNewFile(path,append(raw,'\n'),*a)
}
