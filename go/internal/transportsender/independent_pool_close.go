// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package transportsender

import (
 "context"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

const poolClosedPrefix="pool-closed-"
const poolDeliveredPrefix=".pool-delivered-"

// A closed claim is a small durable ownership receipt, not a second payload.
// Only closed claims may become delivery work. Admission remains per producer,
// while compressed objects reside in one system-wide pool.
type IndependentPoolWork struct{
 ClaimRoot string
 GenerationID string
}

func poolWorkDir(w IndependentPoolWork)(string,error){
 if !filepath.IsAbs(w.ClaimRoot)||!independentClaimSafeID(w.GenerationID){
  return "",errors.New("FI closed pool work identity invalid")
 }
 return filepath.Join(w.ClaimRoot,poolClosedPrefix+w.GenerationID),nil
}

func poolTransferArtifacts(t transportgeneration.TransferResult)[]poolOriginalArtifact{
 return []poolOriginalArtifact{
  {transportgeneration.SignedGenerationMetadataName,t.MetadataSHA256,0},
  {transportgeneration.SealedGenerationPayloadName,t.PayloadSHA256,t.PayloadBytes},
 }
}

func verifyClosedPoolWork(w IndependentPoolWork,sourceID string)(string,IndependentClaim,independentPoolHandoff,error){
 var c IndependentClaim
 var receipt independentPoolHandoff
 dir,err:=poolWorkDir(w)
 if err!=nil{return "",c,receipt,err}
 info,err:=os.Lstat(dir)
 if err!=nil{return "",c,receipt,err}
 if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return "",c,receipt,errors.New("FI closed pool receipt directory invalid")}
 c,err=loadIndependentClaimIntent(dir)
 if err!=nil{return "",c,receipt,err}
 if c.GenerationID!=w.GenerationID||c.SourceID!=sourceID{return "",c,receipt,errors.New("FI closed pool receipt identity differs")}
 // Source-retired is the durable closure witness and carries the exact
 // same transfer as handoff. After delivery, only a valid matching ACK
 // permits absence of the redundant handoff file.
 receipt,err=readPoolHandoff(filepath.Join(dir,poolSourceRetiredName))
 if err!=nil{return "",c,receipt,err}
 digest,err:=independentClaimDigest(c)
 if err!=nil{return "",c,receipt,err}
 if receipt.Version!=independentPoolHandoffVersion||receipt.ClaimSHA256!=digest||
  receipt.Transfer.Descriptor.SourceID!=sourceID||receipt.Transfer.Descriptor.GenerationID!=c.GenerationID||
  receipt.Transfer.Descriptor.ArtifactCount!=uint64(2*len(c.Members)){
  return "",c,receipt,errors.New("FI closed pool receipt does not bind exact claim")
 }
 if err:=validateGenerationTransferResult(receipt.Transfer);err!=nil{return "",c,receipt,err}
 if ok,err:=poolReceiptState(dir,poolHandoffName,receipt);err!=nil{return "",c,receipt,err}else if !ok{
  ack,err:=readClosedPoolAcknowledgedTransfer(dir,c,receipt)
  if err!=nil||ack!=receipt.Transfer{return "",c,receipt,errors.Join(err,errors.New("FI closed pool receipt missing handoff without exact ACK"))}
 }
 return dir,c,receipt,nil
}

// CloseIndependentPoolClaim releases the active claim after durable compressed
// ownership transfer, and reclaims the duplicate local signed generation.
// The last write-through directory rename is delivery admission. A crash
// before that rename resumes the active claim, including partial cleanup.
// Delivery workers must never select pool objects by payload existence alone.
func CloseIndependentPoolClaim(ctx context.Context,source,claimRoot,pool,sourceID string)(IndependentPoolWork,error){
 return closeIndependentPoolClaimAccounted(ctx,source,claimRoot,pool,sourceID,nil)
}
func closeIndependentPoolClaimAccounted(ctx context.Context,source,claimRoot,pool,sourceID string,a *IndependentWorkingAccounting)(IndependentPoolWork,error){
 var zero IndependentPoolWork
 g,err:=commitIndependentPoolHandoffAccounted(ctx,source,claimRoot,pool,sourceID,a)
 if err!=nil{return zero,err}
 dir:=independentClaimDir(claimRoot)
 c,err:=loadIndependentClaimIntent(dir)
 if err!=nil{return zero,err}
 transfer,err:=transportgeneration.WritePublishedGeneration(io.Discard,g.Published)
 if err!=nil{return zero,err}
 digest,err:=independentClaimDigest(c)
 if err!=nil{return zero,err}
 receipt:=independentPoolHandoff{Version:independentPoolHandoffVersion,ClaimSHA256:digest,Transfer:transfer}
 if ok,err:=poolReceiptState(dir,poolSourceRetiredName,receipt);err!=nil||!ok{
  return zero,errors.Join(err,errors.New("FI cannot close claim before durable source retirement"))
 }
 sealed:=filepath.Join(dir,"sealed")
 if a!=nil&&a.ReclaimWorking!=nil{
  if err:=a.ReclaimWorking(ctx,c.GenerationID);err!=nil{return zero,err}
 }else{
  if err:=reclaimPoolOriginalDirectory(filepath.Join(sealed,"generation-"+c.GenerationID),poolTransferArtifacts(transfer));err!=nil{return zero,err}
  if err:=os.Remove(sealed);err!=nil&&!errors.Is(err,os.ErrNotExist){return zero,err}
 }
 entries,err:=os.ReadDir(dir)
 if err!=nil{return zero,err}
 // Do not silently absorb abandoned or foreign files into the closed
 // receipt. Recovery of provisional attempts is a separate bounded task.
 for _,e:=range entries{
  switch e.Name(){
  case "intent.json",poolHandoffName,poolSourceRetiredName:
   if !e.Type().IsRegular(){return zero,errors.New("FI claim receipt not regular")}
  default:return zero,fmt.Errorf("FI claim closure found unreviewed artifact %q",e.Name())
  }
 }
 if len(entries)!=3{return zero,errors.New("FI claim closure requires three exact receipt files")}
 w:=IndependentPoolWork{ClaimRoot:claimRoot,GenerationID:c.GenerationID}
 closed,err:=poolWorkDir(w)
 if err!=nil{return zero,err}
 if _,err:=os.Lstat(closed);!errors.Is(err,os.ErrNotExist){return zero,errors.New("FI closed claim already exists or is unproven")}
 if err:=ctx.Err();err!=nil{return zero,err}
 if err:=publishGenerationDirectory(dir,closed);err!=nil{return zero,err}
 return w,nil
}

// ListIndependentPoolWork discovers only durably closed claims, not staging
// objects. The caller coordinates exclusive delivery ownership per work item.
// Already acknowledged items are also returned for reclamation recovery.
func ListIndependentPoolWork(claimRoot,sourceID string)([]IndependentPoolWork,error){
 out,err:=listIndependentPoolWorkNames(claimRoot,sourceID)
 if err!=nil{return nil,err}
 for _,w:=range out{if _,_,_,err:=verifyClosedPoolWork(w,sourceID);err!=nil{return nil,err}}
 return out,nil
}

// Enumerate only candidate names. The single delivery owner validates
// the exact closed receipt before every delivery or reclamation.
func listIndependentPoolWorkNames(claimRoot,sourceID string)([]IndependentPoolWork,error){
 if !filepath.IsAbs(claimRoot)||sourceID==""{return nil,errors.New("FI pool discovery identity missing")}
 info,err:=os.Lstat(claimRoot)
 if err!=nil{return nil,err}
 if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return nil,errors.New("FI pool claim root invalid")}
 entries,err:=os.ReadDir(claimRoot)
 if err!=nil{return nil,err}
 var out []IndependentPoolWork
 for _,e:=range entries{
  if !strings.HasPrefix(e.Name(),poolClosedPrefix){continue}
  w:=IndependentPoolWork{ClaimRoot:claimRoot,GenerationID:strings.TrimPrefix(e.Name(),poolClosedPrefix)}
  if _,err:=poolWorkDir(w);err!=nil{return nil,err}
  if !e.IsDir()||e.Type()&os.ModeSymlink!=0{return nil,errors.New("FI closed pool candidate is not a directory")}
  out=append(out,w)
 }
 return out,nil
}

// DeliverClosedPoolGeneration transmits exactly the existing signed bytes,
// without rebuilding or consulting producer spool files. An exact receiver
// ACK is persisted before reclamation. Already recorded ACKs can resume
// without a connection, including after the payload was retired.
func DeliverClosedPoolGeneration(ctx context.Context,pool,sourceID string,w IndependentPoolWork,stream io.ReadWriter)(GenerationTransportTransactionResult,error){
 return deliverClosedPoolGenerationAccounted(ctx,pool,sourceID,w,stream,nil)
}
// DeliverClosedPoolGenerationAccounted requires the working-root capability
// for the closed claim's ACK, not the compressed pool's capacity capability.
func DeliverClosedPoolGenerationAccounted(ctx context.Context,pool,sourceID string,w IndependentPoolWork,stream io.ReadWriter,a *IndependentWorkingAccounting)(GenerationTransportTransactionResult,error){
 if err:=a.validate();err!=nil{return GenerationTransportTransactionResult{},err}
 return deliverClosedPoolGenerationAccounted(ctx,pool,sourceID,w,stream,a)
}
func deliverClosedPoolGenerationAccounted(ctx context.Context,pool,sourceID string,w IndependentPoolWork,stream io.ReadWriter,a *IndependentWorkingAccounting)(GenerationTransportTransactionResult,error){
 var zero GenerationTransportTransactionResult
 if ctx==nil{return zero,errors.New("FI pool delivery context required")}
 if err:=ctx.Err();err!=nil{return zero,err}
 if err:=verifyIndependentPoolRoots(w.ClaimRoot,pool);err!=nil{return zero,err}
 dir,c,receipt,err:=verifyClosedPoolWork(w,sourceID)
 if err!=nil{return zero,err}
 if prior,err:=readIndependentDelivery(dir,c);err==nil{
  if prior.Transfer!=receipt.Transfer{return zero,errors.New("FI closed pool ACK differs from admitted transfer")}
  return GenerationTransportTransactionResult{Transfer:prior.Transfer,Acknowledgement:prior.Acknowledgement},nil
 }else if !errors.Is(err,os.ErrNotExist){return zero,err}
 p,err:=transportgeneration.LoadSealedGeneration(filepath.Join(pool,"generation-"+c.GenerationID))
 if err!=nil{return zero,err}
 transfer,err:=transportgeneration.WritePublishedGeneration(io.Discard,p)
 if err!=nil{return zero,err}
 if transfer!=receipt.Transfer{return zero,errors.New("FI closed pool payload differs from admitted transfer")}
 if stream==nil{return zero,errors.New("FI pool delivery requires receiver transport")}
 result,err:=sendGenerationVerified(stream,TransportGeneration{GenerationID:c.GenerationID,GenerationDir:p.DirectoryPath,Published:p})
 if err!=nil{return result,err}
 if result.Transfer!=receipt.Transfer{return result,errors.New("FI pool delivery changed transfer identity")}
 d:=independentDelivery{Version:independentDeliveryVersion,ClaimSHA256:receipt.ClaimSHA256,Transfer:result.Transfer,Acknowledgement:result.Acknowledgement}
 if err:=persistIndependentDeliveryAccounted(dir,c,d,a);err!=nil{return result,err}
 return result,nil
}

// ReclaimClosedPoolGeneration reclaims ONLY the compressed generation
// covered by the durable matching ACK. Move the exact object into a private
// delivered namespace first; a crash during deletion resumes there. The
// compact closed receipt remains for later metadata compaction, not payload
// retention. No producer access is required.
func ReclaimClosedPoolGeneration(ctx context.Context,pool,sourceID string,w IndependentPoolWork)error{
 if ctx==nil{return errors.New("FI pool reclamation context required")}
 if err:=ctx.Err();err!=nil{return err}
 if err:=verifyIndependentPoolRoots(w.ClaimRoot,pool);err!=nil{return err}
 dir,c,receipt,err:=verifyClosedPoolWork(w,sourceID)
 if err!=nil{return err}
 d,err:=readClosedPoolAcknowledgedTransfer(dir,c,receipt)
 if err!=nil{return err}
 if d!=receipt.Transfer{return errors.New("FI pool reclamation lacks exact ACK")}
 active:=filepath.Join(pool,"generation-"+c.GenerationID)
 delivered:=filepath.Join(pool,poolDeliveredPrefix+c.GenerationID)
 if _,err:=os.Lstat(active);err==nil{
  if _,err:=os.Lstat(delivered);!errors.Is(err,os.ErrNotExist){return errors.New("FI pool active and delivered objects conflict")}
  p,err:=transportgeneration.LoadSealedGeneration(active)
  if err!=nil{return err}
  transfer,err:=transportgeneration.WritePublishedGeneration(io.Discard,p)
  if err!=nil{return err}
  if transfer!=receipt.Transfer{return errors.New("FI pool retirement transfer differs")}
  if err:=publishGenerationDirectory(active,delivered);err!=nil{return err}
 }else if !errors.Is(err,os.ErrNotExist){return err}
 return reclaimPoolOriginalDirectory(delivered,poolTransferArtifacts(receipt.Transfer))
}
