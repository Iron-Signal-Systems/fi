// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import (
 "context"
 "errors"
 "fmt"
 "os"
 "path/filepath"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

const rollingRetiredPrefix = "rolling-retired-"
const rollingRetiredSource = "retired-source"

// RollingRetirementProof identifies the exact acknowledged active claim.
// No FIGT transfer, inferred capacity credit or caller-supplied ACK.
// The authority must independently admit native paths, role and volume
// identity and exclude competing mutation before consuming this proof.
type RollingRetirementProof struct {
 GenerationID string
 ClaimSHA256 string
 InventorySHA256 string
 Retired bool
}

func readRollingRetirementAuthority(dir,source,sourceID,id string,maxData,maxManifest,maxEnvelope uint64)(IndependentClaim,RollingRetirementProof,error){
 var zero RollingRetirementProof
 c,err:=loadIndependentClaimIntent(dir)
 if err!=nil{return c,zero,err}
 if c.SourceID!=sourceID||c.GenerationID!=id{return c,zero,errors.New("FI native retirement claim identity differs")}
 if err:=verifyIndependentClaimSource(c,source);err!=nil{return c,zero,err}
 inv,err:=readRollingActiveInventory(dir)
 if err!=nil{return c,zero,err}
 if err:=validateRollingActiveInventory(c,inv,maxData,maxManifest,maxEnvelope);err!=nil{return c,zero,err}
 ack,err:=readRollingReceipt(dir,inv.ClaimSHA256,inv.Signed)
 if err!=nil{return c,zero,err}
 return c,RollingRetirementProof{GenerationID:id,ClaimSHA256:inv.ClaimSHA256,InventorySHA256:ack.InventorySHA256},nil
}

func inspectRollingRetirementDirectory(dir string,c IndependentClaim)error{
 info,err:=os.Lstat(dir)
 if err!=nil{return err}
 if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return errors.New("FI native retirement claim not a real directory")}
 entries,err:=os.ReadDir(dir)
 if err!=nil{return err}
 for _,e:=range entries{
  switch e.Name(){
  case "intent.json",rollingActiveInventoryName,rollingDeliveryName:
   if !e.Type().IsRegular(){return errors.New("FI native retirement receipt not regular")}
  case rollingRetiredSource:
   if !e.IsDir()||e.Type()&os.ModeSymlink!=0{return errors.New("FI native retired-source not a real directory")}
   allowed:=map[string]bool{}
   for _,a:=range poolClaimArtifacts(c){allowed[a.name]=true}
   children,err:=os.ReadDir(filepath.Join(dir,rollingRetiredSource))
   if err!=nil{return err}
   for _,child:=range children{
    if !allowed[child.Name()]||!child.Type().IsRegular(){return fmt.Errorf("FI native unreviewed retirement artifact %q",child.Name())}
   }
  default:return fmt.Errorf("FI native unreviewed retirement receipt %q",e.Name())
  }
 }
 return nil
}

// StageAcknowledgedRollingRetirement is an authority-side namespace
// transaction, not a sender cleanup call. All originals stay on the same
// admitted volume. The exact complete native ACK is verified before any
// move; both members of each pair are checked before the manifest-first
// write-through move. A partially moved pair is resumed from its original
// or private retired location, never copied or deleted. The final rename
// leaves a durable completed claim and all original payload available for
// a separate measured reclamation transaction and checkpoint coverage.
func StageAcknowledgedRollingRetirement(ctx context.Context,lane IndependentPoolLane,sourceID,id string,maxData,maxManifest,maxEnvelope uint64)(RollingRetirementProof,error){
 var zero RollingRetirementProof
 if ctx==nil||lane.ID==""||sourceID==""||!independentClaimSafeID(id){return zero,errors.New("FI native retirement identity required")}
 if err:=ctx.Err();err!=nil{return zero,err}
 if err:=verifyIndependentClaimRoots(lane.Spool,lane.ClaimRoot);err!=nil{return zero,err}
 active:=independentClaimDir(lane.ClaimRoot)
 completed:=filepath.Join(lane.ClaimRoot,rollingRetiredPrefix+id)
 if info,err:=os.Lstat(completed);err==nil{
  if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return zero,errors.New("FI native completed retirement not a real directory")}
  // An unrelated newer active claim is allowed, but a duplicate of
  // this completed ID is not. Never retire the newer claim by mistake.
  if info,err:=os.Lstat(active);err==nil{
   if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return zero,errors.New("FI native active retirement not a real directory")}
   current,err:=loadIndependentClaimIntent(active)
   if err!=nil{return zero,err}
   if current.GenerationID==id{return zero,errors.New("FI duplicate native active and retired claim")}
  }else if !errors.Is(err,os.ErrNotExist){return zero,err}
  c,proof,err:=readRollingRetirementAuthority(completed,lane.Spool,sourceID,id,maxData,maxManifest,maxEnvelope)
  if err!=nil{return zero,err}
  if err:=inspectRollingRetirementDirectory(completed,c);err!=nil{return zero,err}
  // Until measured deletion is separately integrated, every retired
  // artifact must still exist and be exact. Absence is not guessed.
  for _,a:=range poolClaimArtifacts(c){
   if err:=ctx.Err();err!=nil{return zero,err}
   if _,err:=os.Lstat(filepath.Join(lane.Spool,a.name));!errors.Is(err,os.ErrNotExist){return zero,errors.New("FI native retired original still visible")}
   if _,err:=verifyPoolOriginal(filepath.Join(completed,rollingRetiredSource,a.name),a);err!=nil{return zero,err}
  }
  proof.Retired=true
  return proof,nil
 }else if !errors.Is(err,os.ErrNotExist){return zero,err}
 info,err:=os.Lstat(active)
 if err!=nil{return zero,err}
 if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return zero,errors.New("FI native active retirement not a real directory")}
 c,proof,err:=readRollingRetirementAuthority(active,lane.Spool,sourceID,id,maxData,maxManifest,maxEnvelope)
 if err!=nil{return zero,err}
 if err:=inspectRollingRetirementDirectory(active,c);err!=nil{return zero,err}
 retired:=filepath.Join(active,rollingRetiredSource)
 if err:=os.MkdirAll(retired,0700);err!=nil{return zero,err}
 if err:=inspectRollingRetirementDirectory(active,c);err!=nil{return zero,err}
 for _,m:=range c.Members{
  if err:=ctx.Err();err!=nil{return zero,err}
  mn:="batch-"+m.BatchID+".manifest.json"
  dn:="batch-"+m.BatchID+".jsonl"
  manifest,err:=prepareIndependentRetirementArtifact(filepath.Join(lane.Spool,mn),filepath.Join(retired,mn),m.ManifestSHA256,0)
  if err!=nil{return zero,err}
  data,err:=prepareIndependentRetirementArtifact(filepath.Join(lane.Spool,dn),filepath.Join(retired,dn),m.DataSHA256,uint64(m.DataBytes))
  if err!=nil{return zero,err}
  guard,err:=spool.AcquirePublishBoundaryContext(ctx,lane.Spool)
  if err!=nil{return zero,err}
  moveErr:=func()error{
   if err:=publishIndependentRetirementArtifact(manifest);err!=nil{return err}
   return publishIndependentRetirementArtifact(data)
  }()
  if err:=errors.Join(moveErr,guard.Close());err!=nil{return zero,err}
 }
 if err:=ctx.Err();err!=nil{return zero,err}
 if _,err:=os.Lstat(completed);!errors.Is(err,os.ErrNotExist){return zero,errors.New("FI native completed claim exists or unproven")}
 if err:=publishGenerationDirectory(active,completed);err!=nil{return zero,err}
 proof.Retired=true
 return proof,nil
}


// InspectAcknowledgedRollingReclamation validates the durable native
// retired namespace and every remaining original. A missing retired
// artifact is permitted only after the final retirement directory rename.
// No bytes are supplied by the caller and no receipt is removed.
func InspectAcknowledgedRollingReclamation(ctx context.Context,lane IndependentPoolLane,sourceID,id string,maxData,maxManifest,maxEnvelope uint64)(RollingRetirementProof,error){
 var zero RollingRetirementProof
 if ctx==nil||lane.ID==""||sourceID==""||!independentClaimSafeID(id){return zero,errors.New("FI native reclamation identity required")}
 if err:=ctx.Err();err!=nil{return zero,err}
 if err:=verifyIndependentClaimRoots(lane.Spool,lane.ClaimRoot);err!=nil{return zero,err}
 completed:=filepath.Join(lane.ClaimRoot,rollingRetiredPrefix+id)
 info,err:=os.Lstat(completed)
 if err!=nil{return zero,err}
 if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return zero,errors.New("FI native retired claim is not real")}
 active:=independentClaimDir(lane.ClaimRoot)
 if info,err:=os.Lstat(active);err==nil{
  if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return zero,errors.New("FI native active claim is not real")}
  c,err:=loadIndependentClaimIntent(active)
  if err!=nil{return zero,err}
  if c.GenerationID==id{return zero,errors.New("FI native active and retired claim conflict")}
 }else if !errors.Is(err,os.ErrNotExist){return zero,err}
 c,proof,err:=readRollingRetirementAuthority(completed,lane.Spool,sourceID,id,maxData,maxManifest,maxEnvelope)
 if err!=nil{return zero,err}
 if err:=inspectRollingRetirementDirectory(completed,c);err!=nil{return zero,err}
 for _,a:=range poolClaimArtifacts(c){
  if err:=ctx.Err();err!=nil{return zero,err}
  if _,err:=os.Lstat(filepath.Join(lane.Spool,a.name));!errors.Is(err,os.ErrNotExist){return zero,errors.New("FI native retired original still visible")}
  if _,err:=verifyPoolOriginal(filepath.Join(completed,rollingRetiredSource,a.name),a);err!=nil&&!errors.Is(err,os.ErrNotExist){return zero,err}
 }
 proof.Retired=true
 return proof,nil
}

// ReclaimAcknowledgedRollingOriginals is callable only by the installed
// storage authority under its measured reclaim transaction. Exact receipt
// metadata survives. No producer-visible files or raw checkpoints are
// removed; a partially deleted retired directory can be reconciled.
func ReclaimAcknowledgedRollingOriginals(ctx context.Context,lane IndependentPoolLane,sourceID,id string,maxData,maxManifest,maxEnvelope uint64)error{
 if _,err:=InspectAcknowledgedRollingReclamation(ctx,lane,sourceID,id,maxData,maxManifest,maxEnvelope);err!=nil{return err}
 dir:=filepath.Join(lane.ClaimRoot,rollingRetiredPrefix+id)
 c,err:=loadIndependentClaimIntent(dir)
 if err!=nil{return err}
 if err:=ctx.Err();err!=nil{return err}
 return reclaimPoolOriginalDirectory(filepath.Join(dir,rollingRetiredSource),poolClaimArtifacts(c))
}
