// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import (
 "context"
 "encoding/json"
 "errors"
 "io"
 "os"
 "path/filepath"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

const nativeClosedPrefix="rolling-closed-"
const nativeHandoffName="rolling-pool-handoff.json"

func sameNativeFrameIndex(a,b nativeFramePoolIndex)bool{
 if a.Version!=b.Version||a.ClaimSHA256!=b.ClaimSHA256||a.InventorySHA256!=b.InventorySHA256||len(a.Frames)!=len(b.Frames){return false}
 for i,f:=range a.Frames{if f!=b.Frames[i]{return false}}
 return true
}

func readNativeHandoff(dir string,c IndependentClaim,inv rollingActiveInventory,maxWire uint64)(nativeFramePoolIndex,error){
 return readNativeFrameIndexFile(filepath.Join(dir,nativeHandoffName),c,inv,maxWire)
}

func loadNativeHandoffClaim(dir string,lane IndependentPoolLane,sourceID,id string,maxData,maxManifest,maxEnvelope uint64)(IndependentClaim,rollingActiveInventory,error){
 var zero IndependentClaim
 var inv rollingActiveInventory
 info,err:=os.Lstat(dir)
 if err!=nil{return zero,inv,err}
 if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return zero,inv,errors.New("FI native handoff claim directory invalid")}
 c,err:=loadIndependentClaimIntent(dir)
 if err!=nil{return zero,inv,err}
 if c.GenerationID!=id||c.SourceID!=sourceID{return zero,inv,errors.New("FI native handoff identity differs")}
 if err:=verifyIndependentClaimSource(c,lane.Spool);err!=nil{return zero,inv,err}
 inv,err=readRollingActiveInventory(dir)
 if err!=nil{return zero,inv,err}
 if err:=validateRollingActiveInventory(c,inv,maxData,maxManifest,maxEnvelope);err!=nil{return zero,inv,err}
 entries,err:=os.ReadDir(dir)
 if err!=nil{return zero,inv,err}
 for _,e:=range entries{
  switch e.Name(){
  case "intent.json",rollingActiveInventoryName,nativeHandoffName,rollingDeliveryName:
   if !e.Type().IsRegular(){return zero,inv,errors.New("FI native handoff receipt not regular")}
  case rollingRetiredSource:
   if !e.IsDir()||e.Type()&os.ModeSymlink!=0{return zero,inv,errors.New("FI native handoff retired originals invalid")}
   allowed:=map[string]bool{}
   for _,a:=range poolClaimArtifacts(c){allowed[a.name]=true}
   children,err:=os.ReadDir(filepath.Join(dir,e.Name()))
   if err!=nil{return zero,inv,err}
   for _,child:=range children{if !allowed[child.Name()]||!child.Type().IsRegular(){return zero,inv,errors.New("FI native handoff contains unreviewed original")}}
  default:return zero,inv,errors.New("FI native handoff contains unreviewed custody artifact")
  }
 }
 return c,inv,nil
}

func validateNativeHandoffRoute(lane IndependentPoolLane,pool,sourceID,id string)error{
 if lane.ID==""||sourceID==""||!independentClaimSafeID(id){return errors.New("FI native handoff requires exact lane and claim")}
 if err:=verifyIndependentClaimRoots(lane.Spool,lane.ClaimRoot);err!=nil{return err}
 for _,p:=range []string{lane.Spool,lane.ClaimRoot}{if err:=verifyIndependentPoolRoots(p,pool);err!=nil{return err}}
 return nil
}

func loadClosedNativeHandoff(lane IndependentPoolLane,pool,sourceID string,w IndependentPoolWork,maxData,maxManifest,maxEnvelope,maxWire uint64)(string,IndependentClaim,rollingActiveInventory,nativeFramePoolIndex,error){
 var c IndependentClaim
 var inv rollingActiveInventory
 var idx nativeFramePoolIndex
 if w.ClaimRoot!=lane.ClaimRoot{return "",c,inv,idx,errors.New("FI native closed work route differs")}
 if err:=validateNativeHandoffRoute(lane,pool,sourceID,w.GenerationID);err!=nil{return "",c,inv,idx,err}
 dir:=filepath.Join(lane.ClaimRoot,nativeClosedPrefix+w.GenerationID)
 c,inv,err:=loadNativeHandoffClaim(dir,lane,sourceID,w.GenerationID,maxData,maxManifest,maxEnvelope)
 if err!=nil{return "",c,inv,idx,err}
 idx,err=readNativeHandoff(dir,c,inv,maxWire)
 if err!=nil{return "",c,inv,idx,err}
 return dir,c,inv,idx,nil
}

// CloseRollingNativePoolClaim transfers custody without a receiver ACK.
// The caller owns the native admitted lane and pool frame set, excluding
// delivery and reclamation until closure. The immutable index receipt is
// published before moving any originals. No bytes are deleted or credited.
func CloseRollingNativePoolClaim(ctx context.Context,lane IndependentPoolLane,pool,sourceID,id string,maxData,maxManifest,maxEnvelope,maxWire uint64,a *IndependentWorkingAccounting)(IndependentPoolWork,error){
 var zero IndependentPoolWork
 if ctx==nil{return zero,errors.New("FI native handoff context required")}
 if err:=ctx.Err();err!=nil{return zero,err}
 if err:=a.validate();err!=nil{return zero,err}
 if err:=validateNativeHandoffRoute(lane,pool,sourceID,id);err!=nil{return zero,err}
 work:=IndependentPoolWork{ClaimRoot:lane.ClaimRoot,GenerationID:id}
 closed:=filepath.Join(lane.ClaimRoot,nativeClosedPrefix+id)
 active:=independentClaimDir(lane.ClaimRoot)
 frameDir:=filepath.Join(pool,nativeFramePoolPrefix+id)
 if _,err:=os.Lstat(closed);err==nil{
  dir,c,inv,idx,err:=loadClosedNativeHandoff(lane,pool,sourceID,work,maxData,maxManifest,maxEnvelope,maxWire)
  if err!=nil{return zero,err}
  if _,err:=os.Lstat(active);err==nil{
   current,err:=loadIndependentClaimIntent(active)
   if err!=nil{return zero,err}
   if current.GenerationID==id{return zero,errors.New("FI duplicate closed native claim")}
  }else if !errors.Is(err,os.ErrNotExist){return zero,err}
  if _,err:=readRollingReceipt(dir,inv.ClaimSHA256,inv.Signed);errors.Is(err,os.ErrNotExist){
   actual,err:=verifyNativeFramePool(ctx,frameDir,c,inv,maxWire)
   if err!=nil||!sameNativeFrameIndex(actual,idx){return zero,errors.Join(err,errors.New("FI closed native pool custody differs"))}
  }else if err!=nil{return zero,err}
  for _,artifact:=range poolClaimArtifacts(c){
   if _,err:=os.Lstat(filepath.Join(lane.Spool,artifact.name));!errors.Is(err,os.ErrNotExist){return zero,errors.New("FI closed native original still visible")}
  }
  return work,nil
 }else if !errors.Is(err,os.ErrNotExist){return zero,err}
 c,inv,err:=loadNativeHandoffClaim(active,lane,sourceID,id,maxData,maxManifest,maxEnvelope)
 if err!=nil{return zero,err}
 if _,err:=os.Lstat(filepath.Join(active,rollingDeliveryName));!errors.Is(err,os.ErrNotExist){return zero,errors.New("FI offline handoff cannot adopt acknowledged active claim")}
 idx,err:=verifyNativeFramePool(ctx,frameDir,c,inv,maxWire)
 if err!=nil{return zero,err}
 retired:=filepath.Join(active,rollingRetiredSource)
 if prior,err:=readNativeHandoff(active,c,inv,maxWire);err==nil{
  if !sameNativeFrameIndex(prior,idx){return zero,errors.New("FI native frame index changed after handoff")}
 }else if errors.Is(err,os.ErrNotExist){
  if _,err:=os.Lstat(retired);!errors.Is(err,os.ErrNotExist){return zero,errors.New("FI originals moved before native handoff")}
  raw,err:=json.Marshal(idx)
  if err!=nil{return zero,err}
  if err:=persistBoundedAccountedSenderReceipt(active,nativeHandoffName,".rolling-pool-handoff-open-",raw,rollingClosedInventoryMax,a);err!=nil{return zero,err}
  prior,err:=readNativeHandoff(active,c,inv,maxWire)
  if err!=nil||!sameNativeFrameIndex(prior,idx){return zero,errors.Join(err,errors.New("FI native handoff readback differs"))}
 }else{return zero,err}
 if err:=os.MkdirAll(retired,0700);err!=nil{return zero,err}
 if _,_,err:=loadNativeHandoffClaim(active,lane,sourceID,id,maxData,maxManifest,maxEnvelope);err!=nil{return zero,err}
 artifacts:=poolClaimArtifacts(c)
 for i:=0;i<len(artifacts);i+=2{
  if err:=ctx.Err();err!=nil{return zero,err}
  var pair [2]independentRetirementArtifact
  for j:=0;j<2;j++{
   f:=artifacts[i+j]
   pair[j],err=prepareIndependentRetirementArtifact(filepath.Join(lane.Spool,f.name),filepath.Join(retired,f.name),f.digest,f.bytes)
   if err!=nil{return zero,err}
  }
  guard,err:=spool.AcquirePublishBoundaryContext(ctx,lane.Spool)
  if err!=nil{return zero,err}
  moveErr:=func()error{for _,f:=range pair{if err:=publishIndependentRetirementArtifact(f);err!=nil{return err}};return nil}()
  if err:=errors.Join(moveErr,guard.Close());err!=nil{return zero,err}
 }
 if err:=ctx.Err();err!=nil{return zero,err}
 if _,err:=os.Lstat(closed);!errors.Is(err,os.ErrNotExist){return zero,errors.New("FI native closed target exists or unproven")}
 if err:=publishGenerationDirectory(active,closed);err!=nil{return zero,err}
 return work,nil
}

// Detached delivery never reopens the live producer spool. The durable
// index in the closed receipt binds the pool index before network I/O.
func DeliverClosedRollingNativePool(ctx context.Context,lane IndependentPoolLane,pool,sourceID string,w IndependentPoolWork,stream io.ReadWriter,maxData,maxManifest,maxEnvelope,maxWire uint64,a *IndependentWorkingAccounting)error{
 if ctx==nil{return errors.New("FI native closed delivery context required")}
 if err:=ctx.Err();err!=nil{return err}
 if err:=a.validate();err!=nil{return err}
 dir,c,inv,idx,err:=loadClosedNativeHandoff(lane,pool,sourceID,w,maxData,maxManifest,maxEnvelope,maxWire)
 if err!=nil{return err}
 return deliverRetainedNativePool(ctx,dir,pool,c,inv,stream,maxWire,a,&idx)
}
