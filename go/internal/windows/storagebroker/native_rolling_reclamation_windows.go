// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "context"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportsender"
)

func(s poolReclaimScope) measureNativeRetired(ctx context.Context,id string)(ficustody.NativeRetiredClaimFootprint,error){
 if s.spillover{return ficustody.MeasureSpilloverNativeRetiredClaim(ctx,s.placement,s.writers,s.lane,s.pool.VolumeGUID,id,s.maxNodes)}
 return ficustody.MeasureBoundedNativeRetiredClaim(ctx,s.working,s.lane,s.writers,id,s.maxNodes)
}

// Server-side policy, not yet an IPC activation. The installed authority
// must own this lane for the duration and retain its cleanup guard.
// Native measurement separates receipt identity from eligible payload.
// No bytes or paths are accepted from the requesting sender.
func reclaimNativeRetiredOriginals(ctx context.Context,a *ficustody.StorageAccounting,s poolReclaimScope,id string)(uint64,error){
 if ctx==nil||a==nil||s.route.ID==""{return 0,ficustody.ErrAccountingAccess}
 root:=s.workingRootID()
 const maxData uint64=512<<20
 const maxManifest uint64=1<<20
 const maxEnvelope uint64=75<<30
 var witness ficustody.NativeRetiredClaimFootprint
 inspect:=func(ctx context.Context,account,object string)(ficustody.ReclamationFootprint,error){
  if account!=root||object!=id{return ficustody.ReclamationFootprint{},ficustody.ErrAccountingAccess}
  before,err:=s.measureNativeRetired(ctx,id)
  if err!=nil{return ficustody.ReclamationFootprint{},err}
  if _,err:=transportsender.InspectAcknowledgedRollingReclamation(ctx,s.route,s.source,id,maxData,maxManifest,maxEnvelope);err!=nil{return ficustody.ReclamationFootprint{},err}
  after,err:=s.measureNativeRetired(ctx,id)
  if err!=nil{return ficustody.ReclamationFootprint{},err}
  if before!=after||after.Receipts.Identity==""{return ficustody.ReclamationFootprint{},ficustody.ErrReclamationProof}
  witness=after
  return after.Payload,nil
 }
 return a.ReclaimVerifiedObject(ctx,root,id,ficustody.VerifiedReclamation{
  Inspect:inspect,
  Reclaim:func(ctx context.Context,account,object string,before ficustody.ReclamationFootprint)error{
   if account!=root||object!=id||before!=witness.Payload{return ficustody.ErrReclamationProof}
   current,err:=s.measureNativeRetired(ctx,id)
   if err!=nil{return err}
   if current!=witness{return ficustody.ErrReclamationProof}
   return transportsender.ReclaimAcknowledgedRollingOriginals(ctx,s.route,s.source,id,maxData,maxManifest,maxEnvelope)
  },
  VerifyAbsent:func(ctx context.Context,account,object string)error{
   if account!=root||object!=id{return ficustody.ErrAccountingAccess}
   current,err:=s.measureNativeRetired(ctx,id)
   if err!=nil{return err}
   if current.Receipts!=witness.Receipts||current.Payload!=(ficustody.ReclamationFootprint{}){return ficustody.ErrReclamationProof}
   return nil
  },
 })
}
