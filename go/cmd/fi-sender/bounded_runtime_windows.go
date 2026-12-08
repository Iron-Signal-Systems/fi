// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/servicediag"
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "os"
 "path/filepath"
 "strings"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportsender"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
 "github.com/Iron-Signal-Systems/fi/go/internal/volumecoverage"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/certstore"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/storagebroker"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/volumeinventory"
)

// Bounded mode must not fall back to unaccounted persistent error logs.
// A separate bounded operational diagnostics policy is still required.
func reportSenderTerminalError(cfg senderConfig,err error)error{
 if !cfg.BoundedCustody{return persistSenderRuntimeError(err)}
 return servicediag.ReportFailure("FISender",err.Error())
}

func awaitBoundedLaneProof(ctx context.Context,l storagebroker.SenderRuntimeLane,pool ficustody.BoundedRootWitness,poll time.Duration)error{
 if l.Witness.Lane.Producer.ID!=ficustody.USNProducer{return nil}
 if poll<=0{return ficustody.ErrAccountingAccess}
 // Preserve the original proof contract. The producer must publish the
 // exact volume-local native anchor proof; never substitute the host's
 // C: proof for another volume or infer admission from a release file.
 raw,err:=json.Marshal(l.Witness.Root.Identity)
 if err!=nil{return err}
 hash:=sha256.Sum256(raw)
 poolHash:=""
 if strings.EqualFold(pool.VolumeGUID,l.Witness.Root.VolumeGUID){
  raw,err:=json.Marshal(pool.Identity)
  if err!=nil{return err}
  sum:=sha256.Sum256(raw)
  poolHash=hex.EncodeToString(sum[:])
 }
 paths:=l.Witness.Lane.Producer
 for{
  if err:=ctx.Err();err!=nil{return err}
  err:=usncapture.VerifyBoundedSenderReady(filepath.Join(paths.Release,usncapture.BoundedSenderProofName),l.Witness.Root.VolumeGUID,hex.EncodeToString(hash[:]),poolHash)
  if err==nil{return nil}
  if !errors.Is(err,os.ErrNotExist){return err}
  timer:=time.NewTimer(poll)
  select{case <-ctx.Done():timer.Stop();return ctx.Err();case <-timer.C:}
 }
}

func runBoundedSenderRuntimeOwned(ctx context.Context,cfg senderConfig)error{
 return runBoundedSenderRuntimeReady(ctx,cfg,nil)
}
func runBoundedSenderRuntimeReady(ctx context.Context,cfg senderConfig,ready func())(retErr error){
 if ctx==nil||!cfg.BoundedCustody||!cfg.IndependentCustody||cfg.ManifestPath!=""||cfg.BatchSigningCertificateSHA256==""||cfg.GenerationTransferTimeout<=0{return ficustody.ErrAccountingAccess}
 installed,_,err:=config.LoadDefault()
 if err!=nil{return err}
 if !installed.BoundedStorage.Configured()||installed.Source.ID!=cfg.SourceID||
  installed.Sender.GenerationInterval!=cfg.GenerationInterval||installed.Sender.GenerationMaxEncodedBytes!=cfg.GenerationMaxEncodedBytes||
  installed.Sender.GenerationTransferTimeout!=cfg.GenerationTransferTimeout||installed.Sender.PollInterval!=cfg.PollInterval||
  installed.Sender.RetryBackoff!=cfg.RetryBackoff{return ficustody.ErrAccountingAccess}
 // Reuse the existing installed config and primary token comparison.
 if _,_,err:=independentSenderAuthority(cfg);err!=nil{return err}
 inventory,err:=volumeinventory.Discover(ctx)
 if err!=nil{return err}
 plan,err:=volumecoverage.Build(inventory)
 if err!=nil{return err}
 startup,err:=storagebroker.StartupConfigFromSources(installed,plan.Sources)
 if err!=nil{return err}
 poolGUID:=startup.SourceGUIDs[startup.Placement.SenderPool.Drive]
 if poolGUID==""{return errors.New("FI bounded sender requires pool on a proven native source volume")}
 // Reservations remain usable while scheduler cancellation drains active
 // operations. Close cleanly before cancelling the accounting transport.
 capacityCtx,cancel:=context.WithCancel(context.WithoutCancel(ctx))
 defer cancel()
 runtime,err:=storagebroker.OpenSenderRuntime(capacityCtx,startup,poolGUID)
 if err!=nil{return err}
 defer func(){retErr=errors.Join(retErr,runtime.Close())}()
 working,err:=runtime.WorkingAccounting()
 if err!=nil{return err}
 pool,err:=runtime.PoolAccounting()
 if err!=nil{return err}
 routes:=make([]transportsender.IndependentPoolLane,0,len(runtime.Lanes))
 byID:=map[string]storagebroker.SenderRuntimeLane{}
 releaseSources:=map[string]string{}
 for _,lane:=range runtime.Lanes{
  if lane.Schedule.ID==""||byID[lane.Schedule.ID].Schedule.ID!=""{return ficustody.ErrAccountingAccess}
  byID[lane.Schedule.ID]=lane
  routes=append(routes,lane.Schedule)
  if lane.SpilloverReleaseSource!=""{releaseSources[lane.Schedule.ID]=lane.SpilloverReleaseSource}
 }
 // Scheduler callbacks are serialized by the scheduler. Track repeated
 // transient warnings per lane/stage without delaying the retry itself.
 diagnostics:=newSenderRuntimeDiagnostics()
 defer diagnostics.flush()
 schedule:=transportsender.IndependentPoolSchedule{
  Pool:startup.Placement.SenderPool.Path,SourceID:cfg.SourceID,
  MaxPoolBytes:startup.Placement.SenderPool.MaxBytes,MaxGenerationBytes:cfg.GenerationMaxEncodedBytes,
  RolloverInterval:cfg.GenerationInterval,PollInterval:cfg.PollInterval,RetryBackoff:cfg.RetryBackoff,
  DeliveryWorkers:installed.BoundedStorage.DeliveryWorkers,Lanes:routes,Accounting:pool,Working:working,Ready:ready,SpilloverReleaseSources:releaseSources,
  AdmitLane:func(ctx context.Context,route transportsender.IndependentPoolLane)error{
   lane,ok:=byID[route.ID]
   if !ok||lane.Schedule!=route{return ficustody.ErrAccountingAccess}
   return awaitBoundedLaneProof(ctx,lane,runtime.Pool,cfg.PollInterval)
  },
  SealBounded:func(ctx context.Context,lane transportsender.IndependentPoolLane,limit uint64)(transportsender.TransportGeneration,error){
   identity,err:=certstore.LoadLocalMachineSigningIdentity(cfg.BatchSigningCertificateSHA256)
   if err!=nil{return transportsender.TransportGeneration{},err}
   generation,err:=transportsender.SealIndependentClaim(ctx,lane.Spool,lane.ClaimRoot,transportsender.GenerationSealConfig{
    SourceID:cfg.SourceID,BatchSigner:identity.Signer,BatchSigningCertificate:identity.Certificate,
    MaxCanonicalBytes:limit,MaxEncodedBytes:limit,
   })
   return generation,errors.Join(err,identity.Close())
  },
  SealDirect:func(ctx context.Context,lane transportsender.IndependentPoolLane,limit uint64)(transportsender.TransportGeneration,error){
   identity,err:=certstore.LoadLocalMachineSigningIdentity(cfg.BatchSigningCertificateSHA256)
   if err!=nil{return transportsender.TransportGeneration{},err}
   generation,err:=transportsender.SealIndependentClaimDirect(ctx,lane.Spool,lane.ClaimRoot,startup.Placement.SenderPool.Path,transportsender.GenerationSealConfig{
    SourceID:cfg.SourceID,BatchSigner:identity.Signer,BatchSigningCertificate:identity.Certificate,
    MaxCanonicalBytes:limit,MaxEncodedBytes:limit,
   })
   return generation,errors.Join(err,identity.Close())
  },
  DeliverAccounted:func(ctx context.Context,w transportsender.IndependentPoolWork,a *transportsender.IndependentWorkingAccounting)error{
   attempt,cancel:=context.WithTimeout(ctx,cfg.GenerationTransferTimeout)
   defer cancel()
   conn,closeTransport,err:=dialAuthenticatedSenderTransport(attempt,cfg)
   if err!=nil{return err}
   defer closeTransport()
   _,err=transportsender.DeliverClosedPoolGenerationAccounted(attempt,startup.Placement.SenderPool.Path,cfg.SourceID,w,conn,a)
   return err
  },
  Retryable:retryableSenderTransportState,
  Progress:diagnostics.progress,
  Report:diagnostics.report,
 }
 // The approved installed configuration is the peer capability
 // contract. Do not probe an older receiver with an unknown magic.
 if installed.BoundedStorage.RecoveryMembers!=0{
  schedule.RecoveryMembers=installed.BoundedStorage.RecoveryMembers
  schedule.RecoverAccounted=func(ctx context.Context,works []transportsender.IndependentPoolWork,a *transportsender.IndependentWorkingAccounting)(transportsender.RecoverySessionResult,error){
   attempt,cancel:=context.WithTimeout(ctx,cfg.GenerationTransferTimeout)
   defer cancel()
   conn,closeTransport,err:=dialAuthenticatedSenderTransport(attempt,cfg)
   if err!=nil{return transportsender.RecoverySessionResult{},err}
   defer closeTransport()
   return transportsender.DeliverClosedPoolRecoverySession(attempt,startup.Placement.SenderPool.Path,cfg.SourceID,works,conn,a)
  }
 }
 err=transportsender.RunIndependentPoolSchedule(ctx,schedule)
 if ctx.Err()!=nil&&err==ctx.Err(){return nil}
 return err
}
