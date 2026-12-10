// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package transportsender

import (
 "context"
 "errors"
 "os"
 "path/filepath"
)

// InspectClosedNativeWorkingReclamation proves that a detached claim
// retains exact pool custody or a complete receiver ACK. Only the
// private retired originals are eligible; receipt metadata survives.
func InspectClosedNativeWorkingReclamation(ctx context.Context,lane IndependentPoolLane,pool,sourceID,id string)(RollingRetirementProof,error){
 var zero RollingRetirementProof
 if ctx==nil{return zero,errors.New("FI native working reclamation context required")}
 if err:=ctx.Err();err!=nil{return zero,err}
 if err:=validateNativeHandoffRoute(lane,pool,sourceID,id);err!=nil{return zero,err}
 dir:=filepath.Join(lane.ClaimRoot,nativeClosedPrefix+id)
 c,_,err:=loadNativeHandoffClaim(dir,lane,sourceID,id,512<<20,1<<20,75<<30)
 if err!=nil{return zero,err}
 active:=independentClaimDir(lane.ClaimRoot)
 if _,err:=os.Lstat(active);err==nil{
  current,err:=loadIndependentClaimIntent(active)
  if err!=nil{return zero,err}
  if current.GenerationID==id{return zero,errors.New("FI native working reclamation duplicate active claim")}
 }else if !errors.Is(err,os.ErrNotExist){return zero,err}
 proof,err:=verifyClosedNativeCoverage(ctx,dir,lane,pool,sourceID,id)
 if err!=nil{return zero,err}
 for _,a:=range poolClaimArtifacts(c){
  if err:=ctx.Err();err!=nil{return zero,err}
  if _,err:=os.Lstat(filepath.Join(lane.Spool,a.name));!errors.Is(err,os.ErrNotExist){return zero,errors.New("FI native working reclamation original still visible")}
 }
 if _,err:=inspectReclaimDirectory(filepath.Join(dir,rollingRetiredSource),poolClaimArtifacts(c));err!=nil{return zero,err}
 return proof,nil
}

// ReclaimClosedNativeWorkingOriginals is an authority-only primitive.
// Caller must exclude competing mutation and measure actual reclaimed
// bytes in its storage transaction. No producer-visible file is removed.
func ReclaimClosedNativeWorkingOriginals(ctx context.Context,lane IndependentPoolLane,pool,sourceID,id string)error{
 if _,err:=InspectClosedNativeWorkingReclamation(ctx,lane,pool,sourceID,id);err!=nil{return err}
 dir:=filepath.Join(lane.ClaimRoot,nativeClosedPrefix+id)
 c,err:=loadIndependentClaimIntent(dir)
 if err!=nil{return err}
 if err:=ctx.Err();err!=nil{return err}
 return reclaimPoolOriginalDirectory(filepath.Join(dir,rollingRetiredSource),poolClaimArtifacts(c))
}
