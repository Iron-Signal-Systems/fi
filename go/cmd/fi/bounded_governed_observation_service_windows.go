// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import(
 "context"
 "errors"
 "fmt"
 "io"
 "path/filepath"
 "strings"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/runtimeidentity"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/storagebroker"
)

type governedObservationRuntimeLane struct{
 local context.Context
 scope string
 checkpoint *usncapture.IndependentObservationCheckpoint
 history *usncapture.DirectoryHistoryIndex
 roots []usncapture.GovernedProcessingPlan
 paths map[string]string
 publish func([]spool.ReleasedBatch)error
 cleanup *storagebroker.USNWorkingCleanupReader
 input *usncapture.ObservationInputReader
 bindLiveInput func(context.Context)
}

// The source owns raw data, history and group receipts. The governed
// service admits only read access to that namespace and writes only
// its own installed checkpoint and spool. No source service is queried
// or started by this constructor.
func openBoundedGovernedObservationRuntime(ctx context.Context,r *boundedBaselineRuntime,base config.Config,routes []boundedGovernedEvaluation,report serviceAppendRecordFunc)(func(context.Context)error,error){
 interval:=base.Collector.USNObservationEvery
 policy:=usncapture.ObservationPolicy{Version:usncapture.ObservationPolicyVersion,MaxObjectsPerSegment:base.Collector.USNObservationMaxObjectsPerSegment}
 if ctx==nil||r==nil||!governedObservationOwner(base,r.producer)||interval<=0||policy.MaxObjectsPerSegment<1||policy.MaxObjectsPerSegment>65536||report==nil{return nil,ficustody.ErrAccountingAccess}
 image,err:=runtimeidentity.CurrentExecutable()
 if err!=nil{return nil,err}
 collector:=spool.CollectorIdentity{ExecutablePath:image.Path,ExecutableSHA256:image.SHA256}
 var lanes []governedObservationRuntimeLane
 var guards []io.Closer
 defer func(){for _,g:=range guards{_ =g.Close()}}()
 seen:=map[string]bool{}
 for _,source:=range r.discovery.Sources{
  drive,err:=boundedBaselineDrive(r.startup.SourceGUIDs,source.RepresentativeRoot,source.VolumeIdentity.VolumeGUID)
  if err!=nil{return nil,err}
  local,ok:=r.contexts[drive]
  if !ok{continue}
  if seen[drive]{return nil,ficustody.ErrAccountingAccess}
  seen[drive]=true
  own,err:=r.runtime.Lane(drive)
  if err!=nil{return nil,err}
  guard,err:=ficustody.AcquireBoundedCleanupReadGuard(ctx,own.Witness.Root,r.startup.Writers)
  if err!=nil{return nil,err}
  guards=append(guards,guard)
  peer,err:=r.startup.Placement.Lane(drive,ficustody.USNProducer)
  if err!=nil||peer.WorkingRoot!=own.Witness.Lane.WorkingRoot{return nil,ficustody.ErrAccountingAccess}
  layout,err:=ficustody.NewFourProducerWindowsLayout(peer.WorkingRoot)
  if r.producer==ficustody.GovernedObservationProducer{layout,err=ficustody.NewFiveProducerWindowsLayout(peer.WorkingRoot)}
  if err!=nil{return nil,err}
  if _,err:=ficustody.InspectIndependentParent(layout,r.startup.Writers,ficustody.USNProducer,ficustody.ACLProducerParent);err!=nil{return nil,err}
  capture,err:=ficustody.InspectBoundedLeaf(layout,r.startup.Writers,ficustody.USNProducer,ficustody.ACLProducerCapture)
  if err!=nil{return nil,err}
  if capture.FileIndex==0||capture.VolumeSerial!=own.Witness.Root.Identity.VolumeSerial||!strings.HasPrefix(strings.ToLower(capture.FinalPath),strings.ToLower(own.Witness.Root.Identity.FinalPath)+"\\"){return nil,ficustody.ErrAccountingAccess}
  queue:=filepath.Join(peer.Producer.Capture,source.CaptureScopeID)
  seed,err:=usncapture.ReadBoundedSourceSeed(queue)
  if err!=nil{return nil,err}
  rootHash,err:=boundedWitnessHash(own.Witness.Root.Identity)
  if err!=nil||seed.WorkingRootSHA256!=rootHash||seed.Source.ScopeID!=source.CaptureScopeID||seed.Source.VolumeIdentity!=source.VolumeIdentity||len(seed.MonitoredRoots)<2{return nil,errors.Join(err,usncapture.ErrConflict)}
  // Exact root identities must match the original installation witness.
  paths:=map[string]string{}
  for _,route:=range routes{
   lane,ok:=baselineLaneFromContext(route.ctx)
   if !ok{return nil,ficustody.ErrAccountingAccess}
   if !strings.EqualFold(lane.volumeGUID,source.VolumeIdentity.VolumeGUID){continue}
   scope:=configuredScopeID(route.root)
   observed,err:=ntfs.CollectPathStructural(ctx,scope,route.root,route.root)
   if err!=nil{return nil,err}
   matched:=false
   for _,original:=range seed.MonitoredRoots[1:]{
    if original.ScopeID==scope&&strings.EqualFold(original.Path,route.root)&&original.Identity==observed.GovernedRoot.ObjectIdentity&&observed.GovernedRoot.VolumeIdentity==source.VolumeIdentity{matched=true;break}
   }
   if !matched||paths[scope]!=""{return nil,usncapture.ErrConflict}
   paths[scope]=route.root
  }
  if len(paths)!=len(seed.MonitoredRoots)-1{return nil,usncapture.ErrConflict}
  bounded,ok:=baselineLaneFromContext(local)
  if !ok||bounded.producer!=r.producer{return nil,ficustody.ErrAccountingAccess}
  state:=filepath.Join(bounded.state,"observations",source.CaptureScopeID)
  if err:=usncapture.VerifyBoundedObservationSeed(state,seed);err!=nil{return nil,err}
  checkpoint,err:=usncapture.OpenAccountedIndependentObservationCheckpoint(state,queue,seed.Source,bounded.capacity,false)
  if err!=nil{return nil,err}
  retired,err:=storagebroker.ReadUSNRetirementForStartup(own.Witness.Root,r.startup.Writers,queue,seed)
  if err!=nil{return nil,err}
  if retired!=nil&&checkpoint.Cursor().NextUSN==seed.Source.NextUSN{return nil,usncapture.ErrConflict}
  if retired!=nil{if err:=checkpoint.AdoptCompletedWorkingCleanup(*retired);err!=nil{return nil,err}}
  var input *usncapture.ObservationInputReader
  var history *usncapture.DirectoryHistoryIndex
  if r.startup.SharedSpillover{
   if r.producer!=ficustody.GovernedObservationProducer||retired!=nil{return nil,ficustody.ErrAccountingAccess}
   archive,err:=storagebroker.ReadObservationArchiveRetirementForStartup(own.Witness.Root,r.startup.Writers,seed)
   if err!=nil{return nil,err}
   var compact *usncapture.DirectoryHistoryFloor
   if archive!=nil{
    if err:=checkpoint.AdoptCompletedArchiveRetirement(*archive,seed.Source);err!=nil{return nil,err}
    compact=&archive.History
   }
   input=&usncapture.ObservationInputReader{Read:func(before usncapture.Cursor)(usncapture.ObservationInput,error){
    return storagebroker.ReadCommittedObservationInputGuarded(ctx,r.startup,own.Witness.Root,before)
   }}
   if err:=checkpoint.BindCommittedGroupReader(input.Next);err!=nil{return nil,err}
   if err:=checkpoint.RecoverAndRelease(own.Spool.PublishRelease);err!=nil{return nil,err}
   history,err=usncapture.OpenObservationHistoryAtCursor(ctx,queue,seed.Source,checkpoint.Cursor(),compact,input)
   if err!=nil{return nil,err}
  }else{
   history,err=usncapture.OpenBoundedDirectoryHistoryAtRetirement(queue,seed,bounded.capacity,true,retired)
   if err==nil{err=checkpoint.RecoverAndRelease(own.Spool.PublishRelease)}
  }
  if err!=nil{return nil,err}
  var roots []usncapture.GovernedProcessingPlan
  for _,root:=range seed.MonitoredRoots[1:]{
   roots=append(roots,usncapture.GovernedProcessingPlan{ScopeID:root.ScopeID,RootIdentity:root.Identity,Resolve:history.Resolver(root.ScopeID,seed.Source.JournalID,root.Identity)})
  }
  var bindLive func(context.Context)
  if input!=nil{
   bindLive=func(live context.Context){
    input.Read=func(before usncapture.Cursor)(usncapture.ObservationInput,error){
     return storagebroker.ReadCommittedObservationInput(live,r.startup,own.Witness.Root,before)
    }
   }
  }
  lanes=append(lanes,governedObservationRuntimeLane{local,source.CaptureScopeID,checkpoint,history,roots,paths,own.Spool.PublishRelease,&storagebroker.USNWorkingCleanupReader{Root:own.Witness.Root,Writers:r.startup.Writers,Source:queue,Seed:seed},input,bindLive})
 }
 if len(lanes)==0||len(lanes)!=len(r.contexts){return nil,ficustody.ErrAccountingAccess}
 for len(guards)>0{
  guard:=guards[len(guards)-1];guards=guards[:len(guards)-1]
  if err:=guard.Close();err!=nil{return nil,err}
 }
 return func(ctx context.Context)error{
  child,cancel:=context.WithCancel(ctx)
  defer cancel()
  exits:=make(chan error,len(lanes))
  for _,lane:=range lanes{
   go func(l governedObservationRuntimeLane){
    bound,_:=baselineLaneFromContext(l.local)
    local:=context.WithValue(context.WithValue(child,baselineAdmissionKey{},baselineAdmissionFromContext(l.local)),boundedBaselineLaneKey{},bound)
    if l.bindLiveInput!=nil{l.bindLiveInput(local)}
    exits<-runBoundedGovernedObservationLoop(local,l,collector,policy,r.workers,interval,report)
   }(lane)
  }
  first:=<-exits
  if child.Err()==nil&&first==nil{first=errors.New("FI governed observation lane exited unexpectedly")}
  cancel()
  for i:=1;i<len(lanes);i++{first=errors.Join(first,<-exits)}
  return first
 },nil
}
func runBoundedGovernedObservationLoop(ctx context.Context,l governedObservationRuntimeLane,collector spool.CollectorIdentity,policy usncapture.ObservationPolicy,workers int,interval time.Duration,report serviceAppendRecordFunc)error{
 ticker:=time.NewTicker(interval)
 defer ticker.Stop()
 for{
  if ctx.Err()!=nil{return nil}
  if l.cleanup!=nil{
   if l.input!=nil{
    if err:=l.cleanup.PollObservationArchiveRetirement(func(f usncapture.ObservationArchiveRetirement)error{
     if err:=l.checkpoint.AdoptCompletedArchiveRetirement(f,l.cleanup.Seed.Source);err!=nil{return err}
     return l.history.AdoptCompletedHistoryCleanup(f.History)
    });err!=nil{return err}
   }else if err:=l.cleanup.Poll(func(f usncapture.BoundedRetirementRecord)error{
    if err:=l.checkpoint.AdoptCompletedWorkingCleanup(f);err!=nil{return err}
    return l.history.AdoptCompletedHistoryCleanup(f.History)
   });err!=nil{return err}
  }
  // A committed but unreleased group must drain before any new work.
  // Reuse the observation cadence on backpressure; no history scan.
  worked:=false
  err:=l.checkpoint.RetryPendingRelease(l.publish)
  if err==nil{
   worked,err=processBoundedGovernedObservationInput(ctx,l.checkpoint,l.history,l.roots,l.paths,collector,policy,workers,l.publish,l.input)
  }
  if ctx.Err()!=nil{return nil}
  if err!=nil{
   if logErr:=report(serviceRuntimeRecord{Version:serviceRuntimeVersion,RecordKind:"GovernedObservationFailed",ScopeID:l.scope,ObservedAt:serviceNow(),Outcome:serviceOutcomePartial,Error:err.Error()});logErr!=nil{return errors.Join(err,logErr)}
   // Ambiguous publication or corruption cannot be retried blindly.
   if errors.Is(err,usncapture.ErrAmbiguousObservation)||errors.Is(err,usncapture.ErrCorrupt)||errors.Is(err,usncapture.ErrGap)||errors.Is(err,spool.ErrBatchCapacityAuthority)||errors.Is(err,ficustody.ErrStorageAccountingPoisoned){return fmt.Errorf("governed observation %s: %w",l.scope,err)}
  }else if worked{continue}
  select{case <-ctx.Done():return nil;case <-ticker.C:}
 }
}
