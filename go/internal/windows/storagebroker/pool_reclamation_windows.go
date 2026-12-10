// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "context"
 "errors"
 "path/filepath"
 "strings"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportsender"
)

// poolReclaimScope is fixed by the authority's installed placement, not
// by paths or byte counts in an IPC request.
type poolReclaimScope struct{
 pool,working ficustody.BoundedRootWitness
 lane ficustody.BoundedProducerLane
 route transportsender.IndependentPoolLane
 writers ficustody.IndependentWriterSIDs
 source string
 accountingID string
 spillover bool
 placement ficustody.BoundedPlacement
 maxNodes uint64
}

func newPoolReclaimScope(c StartupConfig,roots []ficustody.BoundedRootWitness,source,laneID string)(poolReclaimScope,error){
 var zero poolReclaimScope
 if source==""||c.MaxInventoryNodes==0||laneID==""{return zero,ficustody.ErrAccountingAccess}
 routes,err:=senderScheduleLanes(c.Placement)
 if err!=nil{return zero,err}
 var scope poolReclaimScope
 for i,route:=range routes{
  if route.ID==laneID{scope.lane=c.Placement.Lanes[i];scope.route=route;break}
 }
 if scope.route.ID==""{return zero,ficustody.ErrAccountingAccess}
 for _,w:=range roots{
  if w.Spec==c.Placement.SenderPool{scope.pool=w}
  if w.Spec.Role==ficustody.BoundedWorkingRoot&&w.Spec.Path==scope.lane.WorkingRoot{scope.working=w}
 }
 if scope.pool.Identity.FileIndex==0||scope.working.Identity.FileIndex==0||
  scope.pool.VolumeGUID==""||scope.working.VolumeGUID==""||
  !strings.EqualFold(scope.working.VolumeGUID,c.SourceGUIDs[scope.lane.Drive]){
  return zero,ficustody.ErrAccountingAccess
 }
 if c.independentCapacity(){
  scope.accountingID,err=ficustody.ProducerAccountingRootID(scope.working.Identity.FinalPath,scope.lane.Producer.ID)
  if err!=nil{return zero,err}
 }
 if c.SharedSpillover{scope.placement=c.Placement}
 scope.writers=c.Writers
 scope.source=source
 scope.maxNodes=c.MaxInventoryNodes
 return scope,nil
}

func(s poolReclaimScope) workingRootID()string{
 if s.accountingID!=""{return s.accountingID}
 return strings.ToLower(s.working.Identity.FinalPath)
}
func(s poolReclaimScope) metadataRootID()string{
 if s.spillover{return s.accountingID}
 return strings.ToLower(s.working.Identity.FinalPath)
}

// Derive the alternate sender scope exclusively from installed placement.
// The same physical partition owns both its raw originals and its frozen
// receipts. The ordinary compressed generation remains in the pool root.
func newSpilloverReclaimScope(c StartupConfig,roots []ficustody.BoundedRootWitness,source,primaryID string)(poolReclaimScope,error){
 var zero poolReclaimScope
 if !c.SharedSpillover||!c.independentCapacity(){return zero,ficustody.ErrAccountingAccess}
 s,err:=newPoolReclaimScope(c,roots,source,primaryID)
 if err!=nil{return zero,err}
 parts,err:=ficustody.PlanSpilloverPartitions(c.Placement)
 if err!=nil{return zero,err}
 for _,part:=range parts{
  if part.Lane!=s.lane{continue}
  if s.pool.Identity.FinalPath==""||!strings.EqualFold(s.pool.VolumeGUID,c.SourceGUIDs[c.Placement.SenderPool.Drive]){return zero,ficustody.ErrAccountingAccess}
  s.spillover=true
  s.placement=c.Placement
  s.accountingID=strings.ToLower(strings.TrimRight(s.pool.Identity.FinalPath,"\\")+"\\"+ficustody.SpilloverDirectoryName+"\\"+filepath.Base(part.Path))
  s.route.ID=primaryID+"-spillover"
  s.route.Spool=filepath.Join(part.Path,"spool")
  s.route.ClaimRoot=filepath.Join(part.Path,"generation-raw")
  return s,nil
 }
 return zero,ficustody.ErrAccountingAccess
}

func(s poolReclaimScope) measureClosedReceipt(ctx context.Context,id string)(ficustody.ReclamationFootprint,error){
 if s.spillover{return ficustody.MeasureSpilloverClosedReceipt(ctx,s.placement,s.writers,s.lane,s.pool.VolumeGUID,id,s.maxNodes)}
 return ficustody.MeasureBoundedClosedPoolReceipt(ctx,s.working,s.lane,s.writers,id,s.maxNodes)
}

func(s poolReclaimScope) measureActiveClaim(ctx context.Context)(ficustody.BoundedWorkingClaimFootprint,error){
 if s.spillover{return ficustody.MeasureSpilloverActiveClaim(ctx,s.placement,s.writers,s.lane,s.pool.VolumeGUID,s.maxNodes)}
 return ficustody.MeasureBoundedActiveWorkingClaim(ctx,s.working,s.lane,s.writers,s.maxNodes)
}

// inspect verifies both the durable ACK's native receipt and the exact
// pool artifacts before and after content validation. The caller must
// exclude competing operations on this generation, not on other lanes.
type poolReclaimWitness struct{
 receipt ficustody.ReclamationFootprint
 generation ficustody.BoundedPoolGenerationFootprint
}
func(s poolReclaimScope) inspect(ctx context.Context,root,id string,w *poolReclaimWitness)(ficustody.ReclamationFootprint,error){
 var zero ficustody.ReclamationFootprint
 if root!=strings.ToLower(s.pool.Identity.FinalPath){return zero,ficustody.ErrAccountingAccess}
 receiptBefore,err:=s.measureClosedReceipt(ctx,id)
 if err!=nil{return zero,err}
 before,err:=ficustody.MeasureBoundedPoolGeneration(ctx,s.pool,id,s.maxNodes)
 if err!=nil{return zero,err}
 proof,err:=transportsender.InspectAcknowledgedPoolReclamation(ctx,s.pool.Spec.Path,s.source,s.route,id)
 if err!=nil{return zero,err}
 after,err:=ficustody.MeasureBoundedPoolGeneration(ctx,s.pool,id,s.maxNodes)
 if err!=nil{return zero,err}
 receiptAfter,err:=s.measureClosedReceipt(ctx,id)
 if err!=nil{return zero,err}
 if receiptBefore!=receiptAfter||before!=after||proof.Active!=(after.Active.Identity!="")||proof.Delivered!=(after.Delivered.Identity!=""){
  return zero,ficustody.ErrReclamationProof
 }
 *w=poolReclaimWitness{receipt:receiptAfter,generation:after}
 if proof.Active{return after.Active,nil}
 if proof.Delivered{return after.Delivered,nil}
 return zero,nil
}

func(s poolReclaimScope) checkPoolWitness(ctx context.Context,root,id string,w poolReclaimWitness,absent bool)error{
 if root!=strings.ToLower(s.pool.Identity.FinalPath){return ficustody.ErrAccountingAccess}
 receipt,err:=s.measureClosedReceipt(ctx,id)
 if err!=nil{return err}
 generation,err:=ficustody.MeasureBoundedPoolGeneration(ctx,s.pool,id,s.maxNodes)
 if err!=nil{return err}
 want:=w.generation
 if absent{want=ficustody.BoundedPoolGenerationFootprint{}}
 if receipt!=w.receipt||generation!=want{return ficustody.ErrReclamationProof}
 return nil
}

// reclaimAcknowledgedPool is a server-side policy entry point only.
// Production activation must grant exact pool deletion permissions to
// the dedicated authority and remove the old sender-side deletion path.
// No unrestricted byte credits, caller callbacks or path inputs are
// accepted. The native transport must authenticate FISender, then select
// this scope from installed inventory; no other writer can invoke it.
func reclaimAcknowledgedPool(ctx context.Context,a *ficustody.StorageAccounting,s poolReclaimScope,id string)(uint64,error){
 if a==nil||ctx==nil||s.route.ID==""{return 0,ficustody.ErrAccountingAccess}
 root:=strings.ToLower(s.pool.Identity.FinalPath)
 var witness poolReclaimWitness
 return a.ReclaimVerifiedObject(ctx,root,id,ficustody.VerifiedReclamation{
  Inspect:func(ctx context.Context,root,id string)(ficustody.ReclamationFootprint,error){return s.inspect(ctx,root,id,&witness)},
  Reclaim:func(ctx context.Context,root,id string,before ficustody.ReclamationFootprint)error{
   if before!=witness.generation.Active&&before!=witness.generation.Delivered{return ficustody.ErrReclamationProof}
   if err:=s.checkPoolWitness(ctx,root,id,witness,false);err!=nil{return err}
   return transportsender.ReclaimClosedPoolGeneration(ctx,s.pool.Spec.Path,s.source,transportsender.IndependentPoolWork{ClaimRoot:s.route.ClaimRoot,GenerationID:id})
  },
  VerifyAbsent:func(ctx context.Context,root,id string)error{return s.checkPoolWitness(ctx,root,id,witness,true)},
 })
}

// newPoolReclamationHandler builds a closed native scope table at
// authority startup. The sender SID is supplied by the installed SCM
// service lookup, not by the request. This factory is not an activation
// gate: startup must verify deletion permissions before serving it.
func newPoolReclamationHandler(ctx context.Context,a *ficustody.StorageAccounting,c StartupConfig,roots []ficustody.BoundedRootWitness,source,senderSID string)(ficustody.PoolReclamationHandler,error){
 if ctx==nil||a==nil||senderSID==""||source==""{return nil,ficustody.ErrAccountingAccess}
 routes,err:=senderScheduleLanes(c.Placement)
 if err!=nil||len(routes)==0{return nil,errors.Join(err,ficustody.ErrAccountingAccess)}
 scopes:=map[string]poolReclaimScope{}
 for _,route:=range routes{
  scope,err:=newPoolReclaimScope(c,roots,source,route.ID)
  if err!=nil{return nil,err}
  if scope.pool.Identity.FinalPath==""||scope.working.Identity.FinalPath==""{return nil,ficustody.ErrAccountingAccess}
  scopes[route.ID]=scope
  if c.SharedSpillover{
   alternate,err:=newSpilloverReclaimScope(c,roots,source,route.ID)
   if err!=nil{return nil,err}
   if _,exists:=scopes[alternate.route.ID];exists{return nil,ficustody.ErrAccountingAccess}
   scopes[alternate.route.ID]=alternate
  }
 }
 return func(principal,root,lane,id string)error{
  if principal!=senderSID{return ficustody.ErrAccountingAccess}
  scope,ok:=scopes[lane]
  if !ok||root!=strings.ToLower(scope.pool.Identity.FinalPath){return ficustody.ErrAccountingAccess}
  // Native closed originals may be reclaimed before receiver availability.
  // The separate frame transaction still requires a complete durable ACK.
  // The sender must exclusively own this generation until the IPC returns.
  return reclaimNativePoolRequest(ctx,a,scope,id)
 },nil
}

// Compaction shares the authority's existing native cleanup guard with
// USN/Security custody coverage on this volume. Sender delivery owns this
// closed claim until the authenticated reclamation request returns.
func reclaimRedundantClosedHandoff(ctx context.Context,a *ficustody.StorageAccounting,s poolReclaimScope,id string)error{
 for{
  if err:=ctx.Err();err!=nil{return err}
  guard,err:=ficustody.TryBoundedCleanupGuard(s.working,s.writers,true)
  if errors.Is(err,ficustody.ErrCleanupBusy){
   timer:=time.NewTimer(100*time.Millisecond)
   select{case <-ctx.Done():timer.Stop();return ctx.Err();case <-timer.C:}
   continue
  }
  if err!=nil{return err}
  err=func()error{
   sha,size,err:=transportsender.RedundantClosedPoolHandoff(ctx,s.pool.Spec.Path,s.source,s.route,id)
   if err!=nil||size==0{return err}
   root:=s.metadataRootID()
   _,err=a.ReclaimVerifiedObject(ctx,root,id,ficustody.VerifiedReclamation{
    Inspect:func(ctx context.Context,account,object string)(ficustody.ReclamationFootprint,error){
     if account!=root||object!=id{return ficustody.ReclamationFootprint{},ficustody.ErrAccountingAccess}
     if s.spillover{return ficustody.MeasureSpilloverClosedHandoff(ctx,s.placement,s.writers,s.lane,s.pool.VolumeGUID,id,sha,size)}
     return ficustody.MeasureBoundedClosedPoolHandoff(ctx,s.working,s.lane,s.writers,id,sha,size)
    },
    Reclaim:func(ctx context.Context,account,object string,before ficustody.ReclamationFootprint)error{
     if account!=root||object!=id{return ficustody.ErrAccountingAccess}
     if s.spillover{return ficustody.DeleteSpilloverClosedHandoff(ctx,s.placement,s.writers,s.lane,s.pool.VolumeGUID,id,sha,size,before)}
     return ficustody.DeleteBoundedClosedPoolHandoff(ctx,s.working,s.lane,s.writers,id,sha,size,before)
    },
   })
   return err
  }()
  return errors.Join(err,guard.Close())
 }
}

func reclaimNativePoolRequest(ctx context.Context,a *ficustody.StorageAccounting,s poolReclaimScope,id string)error{
 for{
  if err:=ctx.Err();err!=nil{return err}
  guard,err:=ficustody.TryBoundedCleanupGuard(s.working,s.writers,true)
  if errors.Is(err,ficustody.ErrCleanupBusy){
   timer:=time.NewTimer(100*time.Millisecond)
   select{case <-ctx.Done():timer.Stop();return ctx.Err();case <-timer.C:}
   continue
  }
  if err!=nil{return err}
  err=func()error{
   if _,err:=reclaimNativeClosedOriginals(ctx,a,s,id);err!=nil{return err}
   // Offline success is distinct from acknowledged frame retirement.
   // A present but invalid ACK must never be treated as offline.
   acknowledged,err:=transportsender.NativeClosedAcknowledgementPresent(ctx,s.route,s.pool.Spec.Path,s.source,id)
   if err!=nil||!acknowledged{return err}
   _,err=reclaimNativeAcknowledgedFrames(ctx,a,s,id)
   return err
  }()
  return errors.Join(err,guard.Close())
 }
}
