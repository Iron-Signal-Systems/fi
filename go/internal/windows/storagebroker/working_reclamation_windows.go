// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "fmt"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportsender"
)

func workingCopyFootprint(w ficustody.BoundedWorkingClaimFootprint)(ficustody.ReclamationFootprint,error){
 var out ficustody.ReclamationFootprint
 h:=sha256.New()
 for _,v:=range []struct{name string;f ficustody.ReclamationFootprint}{
  {"retired-source",w.RetiredSource},{"snapshot",w.Snapshot},{"sealed",w.Sealed},
 }{
  if v.f.Identity==""{
   if v.f.Bytes!=0{return ficustody.ReclamationFootprint{},ficustody.ErrReclamationProof}
   continue
  }
  if v.f.Bytes>^uint64(0)-out.Bytes{return ficustody.ReclamationFootprint{},ficustody.ErrReclamationProof}
  out.Bytes+=v.f.Bytes
  fmt.Fprintf(h,"%s:%s:%d\n",v.name,v.f.Identity,v.f.Bytes)
  out.Identity="present"
 }
 if out.Identity!=""{out.Identity=hex.EncodeToString(h.Sum(nil))}
 return out,nil
}

// inspectWorking verifies only the active claim's three eligible copies.
// The shared pool and immutable receipts are read for proof but never
// included in the credit. Independent sender rollover owns the claim
// exclusively until the authority returns; no delivery is admitted yet.
type workingReclaimWitness struct{
 claim ficustody.BoundedWorkingClaimFootprint
 pool ficustody.BoundedPoolGenerationFootprint
}
func(s poolReclaimScope) inspectWorking(ctx context.Context,root,id string,w *workingReclaimWitness)(ficustody.ReclamationFootprint,error){
 var zero ficustody.ReclamationFootprint
 if root!=s.workingRootID(){return zero,ficustody.ErrAccountingAccess}
 before,err:=s.measureActiveClaim(ctx)
 if err!=nil{return zero,err}
 poolBefore,err:=ficustody.MeasureBoundedPoolGeneration(ctx,s.pool,id,s.maxNodes)
 if err!=nil{return zero,err}
 if poolBefore.Active.Identity==""||poolBefore.Delivered.Identity!=""{return zero,ficustody.ErrReclamationProof}
 proof,err:=transportsender.InspectWorkingReclamation(ctx,s.pool.Spec.Path,s.source,s.route,id)
 if err!=nil{return zero,err}
 after,err:=s.measureActiveClaim(ctx)
 if err!=nil{return zero,err}
 poolAfter,err:=ficustody.MeasureBoundedPoolGeneration(ctx,s.pool,id,s.maxNodes)
 if err!=nil{return zero,err}
 if before!=after||poolBefore!=poolAfter||
  proof.RetiredSource!=(after.RetiredSource.Identity!="")||
  proof.Snapshot!=(after.Snapshot.Identity!="")||
  proof.Sealed!=(after.Sealed.Identity!=""){return zero,ficustody.ErrReclamationProof}
 *w=workingReclaimWitness{claim:after,pool:poolAfter}
 return workingCopyFootprint(after)
}

// The sender owns this active claim exclusively until the request returns.
// Reopen native identities without rereading the immutable payload. The
// transport deletion operation still independently validates exact content.
func(s poolReclaimScope) checkWorkingWitness(ctx context.Context,root,id string,w workingReclaimWitness,absent bool)error{
 if root!=s.workingRootID(){return ficustody.ErrAccountingAccess}
 claim,err:=s.measureActiveClaim(ctx)
 if err!=nil{return err}
 pool,err:=ficustody.MeasureBoundedPoolGeneration(ctx,s.pool,id,s.maxNodes)
 if err!=nil{return err}
 want:=w.claim
 if absent{want=ficustody.BoundedWorkingClaimFootprint{Receipts:w.claim.Receipts}}
 if claim!=want||pool!=w.pool{return ficustody.ErrReclamationProof}
 return nil
}

// Server-owned policy. Do not enable it through IPC until the bounded
// frozen namespace has authority-specific deletion rights, and the
// sender's actual execution path delegates instead of deleting locally.
func reclaimTransferredWorking(ctx context.Context,a *ficustody.StorageAccounting,s poolReclaimScope,id string)(uint64,error){
 if ctx==nil||a==nil||s.route.ID==""{return 0,ficustody.ErrAccountingAccess}
 root:=s.workingRootID()
 var witness workingReclaimWitness
 return a.ReclaimVerifiedObject(ctx,root,id,ficustody.VerifiedReclamation{
  Inspect:func(ctx context.Context,root,id string)(ficustody.ReclamationFootprint,error){return s.inspectWorking(ctx,root,id,&witness)},
  Reclaim:func(ctx context.Context,root,id string,before ficustody.ReclamationFootprint)error{
   measured,err:=workingCopyFootprint(witness.claim)
   if err!=nil||measured!=before{return errors.Join(err,ficustody.ErrReclamationProof)}
   if err:=s.checkWorkingWitness(ctx,root,id,witness,false);err!=nil{return err}
   return transportsender.ReclaimTransferredWorkingCopies(ctx,s.pool.Spec.Path,s.source,s.route,id)
  },
  VerifyAbsent:func(ctx context.Context,root,id string)error{return s.checkWorkingWitness(ctx,root,id,witness,true)},
 })
}

// Select only installed sender lanes and their exact working roots. The
// pool policy cannot be selected with a working request or vice versa.
func newWorkingReclamationHandler(ctx context.Context,a *ficustody.StorageAccounting,c StartupConfig,roots []ficustody.BoundedRootWitness,source,senderSID string)(ficustody.PoolReclamationHandler,error){
 if ctx==nil||a==nil||senderSID==""||source==""{return nil,ficustody.ErrAccountingAccess}
 routes,err:=senderScheduleLanes(c.Placement)
 if err!=nil||len(routes)==0{return nil,errors.Join(err,ficustody.ErrAccountingAccess)}
 scopes:=map[string]poolReclaimScope{}
 for _,route:=range routes{
  scope,err:=newPoolReclaimScope(c,roots,source,route.ID)
  if err!=nil{return nil,err}
  if scope.pool.Identity.FinalPath==""||scope.working.Identity.FinalPath==""{return nil,ficustody.ErrAccountingAccess}
  // Startup independently proves the new frozen ACL on every lane,
  // before any writer is enabled. A root inventory alone is not enough.
  layout,err:=ficustody.NewFourProducerWindowsLayout(scope.lane.WorkingRoot)
  if c.Writers.GovernedObservation!=""{layout,err=ficustody.NewFiveProducerWindowsLayout(scope.lane.WorkingRoot)}
  if err!=nil{return nil,err}
  if _,err:=ficustody.InspectBoundedLeaf(layout,c.Writers,scope.lane.Producer.ID,ficustody.ACLSenderFrozen);err!=nil{return nil,err}
  scopes[route.ID]=scope
  if c.SharedSpillover{
   alternate,err:=newSpilloverReclaimScope(c,roots,source,route.ID)
   if err!=nil{return nil,err}
   witness,err:=ficustody.InspectSenderSpillover(c.Placement,c.Writers,scope.lane,scope.pool.VolumeGUID)
   if err!=nil{return nil,err}
   if witness.SpoolPath!=alternate.route.Spool||witness.ClaimPath!=alternate.route.ClaimRoot||
    witness.Partition.Pool!=scope.pool||!strings.EqualFold(witness.Partition.Partition.FinalPath,alternate.workingRootID()){return nil,ficustody.ErrReclamationProof}
   if _,exists:=scopes[alternate.route.ID];exists{return nil,ficustody.ErrAccountingAccess}
   scopes[alternate.route.ID]=alternate
  }
 }
 var telemetryRoot ficustody.BoundedRootWitness
 if c.SharedSpillover{
  for _,w:=range roots{if w.Spec.Role==ficustody.BoundedWorkingRoot&&w.Spec.Path==c.Placement.Anchor{telemetryRoot=w;break}}
  if telemetryRoot.Identity.FileIndex==0{return nil,ficustody.ErrAccountingAccess}
  if _,_,err:=ficustody.InspectTelemetryPublication(c.Placement,c.Writers,telemetryRoot);err!=nil{return nil,err}
 }
 return func(principal,root,lane,id string)error{
  if principal!=senderSID{return ficustody.ErrAccountingAccess}
  if lane==telemetryReclaimLane{
   if !c.SharedSpillover||root!=strings.ToLower(telemetryRoot.Identity.FinalPath){return ficustody.ErrAccountingAccess}
   return reclaimTelemetryPayload(ctx,a,c,telemetryRoot,id)
  }
  scope,ok:=scopes[lane]
  if !ok||root!=scope.workingRootID(){return ficustody.ErrAccountingAccess}
  _,err:=reclaimTransferredWorking(ctx,a,scope,id)
  return err
 },nil
}
