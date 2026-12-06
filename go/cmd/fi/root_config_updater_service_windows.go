// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
 "context"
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

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/process"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/rooteval"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/usn"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/storagebroker"
 "golang.org/x/sys/windows/svc"
)

const rootConfigPublisherServiceName="FIRootConfigUpdater"
type fiRootConfigUpdater struct{}

func runRootConfigUpdaterService()error{
 return svc.Run(rootConfigPublisherServiceName,&fiRootConfigUpdater{})
}
func (w *fiRootConfigUpdater)Execute(_ []string,changes <-chan svc.ChangeRequest,
 statuses chan<- svc.Status)(bool,uint32){
 statuses<-svc.Status{State:svc.StartPending}
 value,_,err:=config.LoadDefault()
 if err!=nil{return false,1}
 if err:=process.InstallConfiguredServiceCPUJob(value.ProducerResources.ServiceCPU.RootConfigUpdater);err!=nil{recordRootConfigPublisherError(err);return false,1}
 ctx,cancel:=context.WithCancel(context.Background())
 defer cancel()
 statuses<-svc.Status{State:svc.Running,Accepts:svc.AcceptStop|svc.AcceptShutdown}
 ticker:=time.NewTicker(15*time.Second)
 defer ticker.Stop()
 // The publisher is never a prerequisite for the USN service. Its own
 // errors are retained, and it keeps running for retry/explicit reevaluation.
 for{
  if err:=runRootConfigPublicationPass(ctx);err!=nil{
   recordRootConfigPublisherError(err)
  }
  select{
  case <-ticker.C:
  case cmd,ok:=<-changes:
   if !ok||cmd.Cmd==svc.Stop||cmd.Cmd==svc.Shutdown{
    cancel()
    statuses<-svc.Status{State:svc.StopPending}
    return false,0
   }
   if cmd.Cmd==svc.Interrogate{
    statuses<-svc.Status{State:svc.Running,Accepts:svc.AcceptStop|svc.AcceptShutdown}
   }
  }
 }
}
func recordRootConfigPublisherError(err error){
 value,configPath,loadErr:=config.LoadDefault()
 if loadErr!=nil{return}
 if value.BoundedStorage.Configured(){_,_=fmt.Fprintf(os.Stderr,"FI root config publisher: %v\n",err);return}
 state:=filepath.Join(value.Storage.StateDir,"root-config-publisher")
 if value.Storage.Layout==config.IndependentStorageLayout{state=filepath.Join(filepath.Dir(configPath),"root-config-publisher")}
 _ =appendRootEvaluationEvent(state,
  map[string]any{"version":"fi-root-config-publisher/1",
   "at":time.Now().UTC().Format(time.RFC3339Nano),"error":err.Error()})
}
type verifiedBaselineReceipt struct {
 Version string `json:"version"`
 RunID string `json:"run_id"`
 Root string `json:"root"`
 Scope string `json:"scope_id"`
 Started string `json:"started_utc"`
 Finished string `json:"finished_utc"`
 Outcome string `json:"outcome"`
 Explicit bool `json:"explicit_reevaluation"`
 NotSnapshot bool `json:"not_point_in_time_snapshot"`
 Files int64 `json:"file_observations"`
 Errors int64 `json:"collection_errors"`
 HashErrors int64 `json:"hash_errors"`
 BatchCount int64 `json:"verified_batches"`
 CatalogPath string `json:"batch_catalog_path"`
 CatalogSHA256 string `json:"batch_catalog_sha256"`
 TaskHead int64 `json:"journal_task_head"`
 TaskTail int64 `json:"journal_task_tail"`
}
func validateVerifiedBaselineReceipt(rootState,root string,raw []byte)(verifiedBaselineReceipt,error){
 var receipt verifiedBaselineReceipt
 if len(raw)>1<<20||len(raw)==0{return receipt,errors.New("root evaluation receipt empty or unbounded")}
 if err:=json.Unmarshal(raw,&receipt);err!=nil{return receipt,err}
 if receipt.Version!=rootEvaluationRunVersion ||receipt.Root!=root ||
  receipt.Scope!=configuredScopeID(root)||
  receipt.Outcome!="TraversalCompleted"||!receipt.NotSnapshot||
  receipt.Files<=0||receipt.Errors!=0||receipt.HashErrors!=0||
  receipt.TaskHead!=receipt.TaskTail||receipt.BatchCount<=0{
  return receipt,errors.New("root evaluation receipt does not prove complete independent traversal")
 }
 if receipt.RunID==""||filepath.Base(receipt.RunID)!=receipt.RunID||
   strings.ContainsAny(receipt.RunID,`\/:`){
  return receipt,errors.New("root evaluation run ID is unsafe")
 }
 if _,err:=time.Parse(time.RFC3339Nano,receipt.Started);err!=nil{return receipt,err}
 if _,err:=time.Parse(time.RFC3339Nano,receipt.Finished);err!=nil{return receipt,err}
 if len(receipt.CatalogSHA256)!=64{return receipt,errors.New("root catalog SHA-256 missing")}
 expected:=filepath.Join(rootState,"runs",receipt.RunID,"manifests.jsonl")
 if !strings.EqualFold(filepath.Clean(receipt.CatalogPath),filepath.Clean(expected)){
  return receipt,errors.New("root evaluation receipt catalog escaped its run directory")
 }
 return receipt,nil
}
func verifyCompletedBaselineReceiptCatalog(ctx context.Context,stateDir string,
 receipt verifiedBaselineReceipt)error{
 return verifyCompletedBaselineReceiptCatalogInSpool(ctx,stateDir,receipt,"")
}
func verifyCompletedBaselineReceiptCatalogInSpool(ctx context.Context,stateDir string,receipt verifiedBaselineReceipt,expectedSpool string)error{
 journalDir:=filepath.Join(stateDir,"runs",receipt.RunID)
 // Manifest JSON bytes are matched to the ledger's receipt SHA-256. The
 // evaluator previously verified the referenced spool data before commit.
 // The normal FI sender and SoR will independently verify that data again.
 p,hash,err:=rooteval.InspectCompleted(journalDir,receipt.Root,receipt.RunID,receipt.Started,func(batch rooteval.Batch)error{
  if err:=ctx.Err();err!=nil{return err}
  if !filepath.IsAbs(batch.ManifestPath){
   return errors.New("root baseline manifest path is not absolute")
  }
  if expectedSpool!=""{
   if _,err:=baselineReleaseMember(expectedSpool,batch);err!=nil{return err}
  }
  f,err:=os.Open(batch.ManifestPath)
  if errors.Is(err,os.ErrNotExist){
   // The sender legitimately reclaims published spool artifacts after
   // transport acceptance. The verified catalog remains in durable
   // independent evaluation state and is cryptographically bound to the
   // completed receipt; absence does not assert receiver acceptance.
   return nil
  }
  if err!=nil{return err}
  digest:=sha256.New()
  _,readErr:=io.Copy(digest,io.LimitReader(f,1<<20))
  closeErr:=f.Close()
  if err:=errors.Join(readErr,closeErr);err!=nil{return err}
  if hex.EncodeToString(digest.Sum(nil))!=batch.ManifestSHA256{
   return fmt.Errorf("retained root baseline manifest differs from verified catalog: %s",batch.ManifestPath)
  }
  return nil
 })
 if err!=nil{return err}
 if p.Head!=p.Tail||p.FileObservations!=receipt.Files||p.CollectionErrors!=0||
    p.HashErrors!=0||p.IncompleteObservations!=0||p.BatchCount!=receipt.BatchCount||hash!=receipt.CatalogSHA256{
  return errors.New("root evaluation receipt and read-only durable catalog disagree")
 }
 return nil
}
func runRootConfigPublicationPass(ctx context.Context)error{
 cfg,configPath,err:=config.LoadDefault()
 if err!=nil{return err}
 if cfg.VersionID!=config.Version11||cfg.Collector.USNMode!="volume-source-v1"{
  return errors.New("root config publisher requires current volume-source-v1 configuration")
 }
 // The publisher sees the same configured roots as the collector but has
 // SYSTEM authority ONLY for the validated metadata-only atomic edit.
 state:=cfg.Storage.StateDir
 var bounded *storagebroker.StartupConfig
 if cfg.BoundedStorage.Configured(){
  discovery,err:=discoverServerBaselineVolumePlan(ctx)
  if err!=nil{return err}
  startup,err:=storagebroker.StartupConfigFromSources(cfg,discovery.Sources)
  if err!=nil{return err}
  // LocalSystem verifies installed read-only witnesses, not a producer
  // token or writable accounting capability. Never inspect a legacy path.
  if _,err:=ficustody.VerifyBoundedInstalledPlacement(startup.Placement,startup.Writers,startup.SourceGUIDs);err!=nil{return err}
  bounded=&startup
 }else if cfg.Storage.Layout==config.IndependentStorageLayout{
  layout,err:=ficustody.NewIndependentWindowsLayout(cfg.Storage.CustodyRoot)
  if err!=nil{return err}
  lane,err:=layout.Producer(ficustody.GovernedProducer)
  if err!=nil{return err}
  w:=cfg.Storage.IndependentWriters
  s:=ficustody.IndependentWriterSIDs{Server:w.Server,Governed:w.Governed,USN:w.USN,Sender:w.Sender}
  if _,err:=ficustody.InspectIndependentParent(layout,s,"",ficustody.ACLAnchorParent);err!=nil{return err}
  if _,err:=ficustody.InspectIndependentParent(layout,s,ficustody.GovernedProducer,ficustody.ACLProducerParent);err!=nil{return err}
  if _,err:=ficustody.InspectIndependentLeaf(layout,s,ficustody.GovernedProducer,ficustody.ACLProducerState);err!=nil{return err}
  state=lane.State
 }else if err:=usn.VerifyVolumeSourceStorageIsolation(cfg);err!=nil{return err}
 for _,root:=range cfg.GovernedRoots{
  if err:=ctx.Err();err!=nil{return err}
  localState,localSpool:=state,""
  if bounded!=nil{
   native,err:=ntfs.ResolveBaselineNamespace(ctx,root)
   if err!=nil{return err}
   drive,err:=boundedBaselineDrive(bounded.SourceGUIDs,root,native.Volume.VolumeGUID)
   if err!=nil{return err}
   lane,err:=bounded.Placement.Lane(drive,ficustody.GovernedProducer)
   if err!=nil{return err}
   localState,localSpool=lane.Producer.State,lane.Producer.Spool
  }
  rootState:=rootEvaluationStateDir(localState,root)
  entries,err:=os.ReadDir(rootState)
  if errors.Is(err,os.ErrNotExist){continue}
  if err!=nil{return err}
  var selected verifiedBaselineReceipt
  selectedPath:=""
  var selectedHash string
  var selectedAt time.Time
  for _,entry:=range entries{
   if entry.IsDir()||!strings.HasPrefix(entry.Name(),"run-")||
     !strings.HasSuffix(entry.Name(),".json"){continue}
   path:=filepath.Join(rootState,entry.Name())
   raw,err:=os.ReadFile(path)
   if err!=nil{continue}
   receipt,err:=validateVerifiedBaselineReceipt(rootState,root,raw)
   if err!=nil{continue}
   digest:=sha256.Sum256(raw)
   timeValue,err:=time.Parse(time.RFC3339Nano,receipt.Finished)
   if err!=nil{continue}
   current,_,err:=config.LoadDefault()
   if err!=nil{return err}
   index:=-1
   for i,candidate:=range current.GovernedRoots{if strings.EqualFold(candidate,root){index=i;break}}
   if index<0{return errors.New("root removed from current FI config during baseline publication")}
   meta:=current.RootBaselines[index]
   if meta.Baseline{
    prev,err:=time.Parse(time.RFC3339Nano,meta.BaselineDate)
    if err!=nil{return err}
    // A completed root is never re-evaluated unless a NEW explicit
    // reevaluation finished later than the existing verified run.
    if !receipt.Explicit||!timeValue.After(prev){continue}
   }else if !receipt.Explicit{
    // An operator-requested reevaluation can replace a failed/partial
    // initial attempt. Never claim that the original partial run completed;
    // the distinct new run and its exact evidence remain preserved.
    attemptRaw,err:=os.ReadFile(filepath.Join(rootState,"initial.started.json"))
    if err!=nil{continue}
    var attempt initialEvaluationAttempt
    if json.Unmarshal(attemptRaw,&attempt)!=nil||attempt.RunID!=receipt.RunID{continue}
   }
   if selectedPath==""||timeValue.After(selectedAt){
    selected=receipt
    selectedAt=timeValue
    selectedPath=path
    selectedHash="sha256:"+hex.EncodeToString(digest[:])
   }
  }
  if selectedPath==""{continue}
  if err:=verifyCompletedBaselineReceiptCatalogInSpool(ctx,rootState,selected,localSpool);err!=nil{
   return fmt.Errorf("root %q completed evidence rejected: %w",root,err)
  }
  if err:=reconcileCompletedRootEvaluation(configPath,root,selectedPath,
    selected.Finished,selectedHash);err!=nil{
   return fmt.Errorf("root %q protected config publication: %w",root,err)
  }
  if bounded!=nil{
   _,_=fmt.Fprintf(os.Stderr,"FI root config publisher: root=%q receipt=%s AdminProtectedConfigUpdated\n",root,selectedHash)
   continue
  }
  auditState:=rootState
  if cfg.Storage.Layout==config.IndependentStorageLayout{
   auditState=filepath.Join(filepath.Dir(configPath),"root-config-publisher")
  }
  _ =appendRootEvaluationEvent(auditState,map[string]any{
   "version":"fi-root-config-publisher/1",
   "run_id":selected.RunID,"root":root,
   "at":time.Now().UTC().Format(time.RFC3339Nano),
   "outcome":"AdminProtectedConfigUpdated",
   "receipt_sha256":selectedHash})
 }
 return nil
}
