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

 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

// WorkingReclamationProof identifies the three exact working copies
// eligible for retirement before any backend acknowledgement. The
// retained active claim and its two receipts are not reclaimable here.
type WorkingReclamationProof struct{
 GenerationID string
 Transfer transportgeneration.TransferResult
 RetiredSource,Snapshot,Sealed bool
}

func inspectReclaimDirectory(dir string,artifacts []poolOriginalArtifact)(bool,error){
 info,err:=os.Lstat(dir)
 if errors.Is(err,os.ErrNotExist){return false,nil}
 if err!=nil{return false,err}
 if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return false,errors.New("FI working reclamation object not a real directory")}
 allowed:=map[string]poolOriginalArtifact{}
 for _,a:=range artifacts{allowed[a.name]=a}
 entries,err:=os.ReadDir(dir)
 if err!=nil{return false,err}
 for _,e:=range entries{
  a,ok:=allowed[e.Name()]
  if !ok||!e.Type().IsRegular(){return false,fmt.Errorf("FI unexpected working reclamation artifact %q",e.Name())}
  if _,err:=verifyPoolOriginal(filepath.Join(dir,e.Name()),a);err!=nil{return false,err}
 }
 return true,nil
}

// InspectWorkingReclamation independently verifies compressed custody,
// both durable handoff receipts, exact source retirement and every
// surviving working artifact. Missing copies are legal only after the
// durable retirement receipt. A caller must independently verify native
// identities and exclude competing mutation of the active claim.
func InspectWorkingReclamation(ctx context.Context,pool,sourceID string,lane IndependentPoolLane,id string)(WorkingReclamationProof,error){
 var zero WorkingReclamationProof
 if ctx==nil||sourceID==""||lane.ID==""||!independentClaimSafeID(id){return zero,errors.New("FI working reclamation identity invalid")}
 if err:=ctx.Err();err!=nil{return zero,err}
 if err:=verifyIndependentClaimRoots(lane.Spool,lane.ClaimRoot);err!=nil{return zero,err}
 for _,local:=range []string{lane.Spool,lane.ClaimRoot}{if err:=verifyIndependentPoolRoots(local,pool);err!=nil{return zero,err}}
 dir:=independentClaimDir(lane.ClaimRoot)
 c,err:=loadIndependentClaimIntent(dir)
 if err!=nil{return zero,err}
 if c.GenerationID!=id||c.SourceID!=sourceID{return zero,errors.New("FI working reclamation claim identity differs")}
 if err:=verifyIndependentClaimSource(c,lane.Spool);err!=nil{return zero,err}
 p,err:=transportgeneration.LoadSealedGeneration(filepath.Join(pool,"generation-"+id))
 if err!=nil{return zero,err}
 if err:=verifyIndependentSealedMembership(ctx,c,p);err!=nil{return zero,err}
 transfer,err:=transportgeneration.WritePublishedGeneration(io.Discard,p)
 if err!=nil{return zero,err}
 digest,err:=independentClaimDigest(c)
 if err!=nil{return zero,err}
 receipt:=independentPoolHandoff{Version:independentPoolHandoffVersion,ClaimSHA256:digest,Transfer:transfer}
 for _,name:=range []string{poolHandoffName,poolSourceRetiredName}{
  ok,err:=poolReceiptState(dir,name,receipt)
  if err!=nil||!ok{return zero,errors.Join(err,errors.New("FI working reclamation lacks durable custody receipts"))}
 }
 artifacts:=poolClaimArtifacts(c)
 for _,a:=range artifacts{
  if _,err:=os.Lstat(filepath.Join(lane.Spool,a.name));!errors.Is(err,os.ErrNotExist){return zero,fmt.Errorf("FI working reclamation source still visible: %s",a.name)}
 }
 out:=WorkingReclamationProof{GenerationID:id,Transfer:transfer}
 out.RetiredSource,err=inspectReclaimDirectory(filepath.Join(dir,"retired-source"),artifacts)
 if err!=nil{return zero,err}
 out.Snapshot,err=inspectReclaimDirectory(filepath.Join(dir,"snapshot"),artifacts)
 if err!=nil{return zero,err}
 sealed:=filepath.Join(dir,"sealed")
 if info,err:=os.Lstat(sealed);err==nil{
  if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return zero,errors.New("FI sealed working root invalid")}
  entries,err:=os.ReadDir(sealed)
  if err!=nil{return zero,err}
  for _,e:=range entries{if e.Name()!="generation-"+id||!e.IsDir()||e.Type()&os.ModeSymlink!=0{return zero,errors.New("FI unexpected sealed working object")}}
  if _,err:=inspectReclaimDirectory(filepath.Join(sealed,"generation-"+id),poolTransferArtifacts(transfer));err!=nil{return zero,err}
  out.Sealed=true
 }else if !errors.Is(err,os.ErrNotExist){return zero,err}
 entries,err:=os.ReadDir(dir)
 if err!=nil{return zero,err}
 for _,e:=range entries{
  switch e.Name(){
  case "intent.json",poolHandoffName,poolSourceRetiredName:
   if !e.Type().IsRegular(){return zero,errors.New("FI working receipt not regular")}
  case "retired-source","snapshot","sealed":
   if !e.IsDir()||e.Type()&os.ModeSymlink!=0{return zero,errors.New("FI working copy not real")}
  default:return zero,fmt.Errorf("FI unreviewed active claim artifact %q",e.Name())
  }
 }
 return out,nil
}

// ReclaimTransferredWorkingCopies performs only exact verified cleanup.
// The authority must measure and credit these objects itself; this
// operation returns no client-supplied or inferred byte count.
func ReclaimTransferredWorkingCopies(ctx context.Context,pool,sourceID string,lane IndependentPoolLane,id string)error{
 proof,err:=InspectWorkingReclamation(ctx,pool,sourceID,lane,id)
 if err!=nil{return err}
 dir:=independentClaimDir(lane.ClaimRoot)
 c,err:=loadIndependentClaimIntent(dir)
 if err!=nil{return err}
 for _,name:=range []string{"retired-source","snapshot"}{
  if err:=ctx.Err();err!=nil{return err}
  if err:=reclaimPoolOriginalDirectory(filepath.Join(dir,name),poolClaimArtifacts(c));err!=nil{return err}
 }
 if err:=ctx.Err();err!=nil{return err}
 sealed:=filepath.Join(dir,"sealed")
 if err:=reclaimPoolOriginalDirectory(filepath.Join(sealed,"generation-"+id),poolTransferArtifacts(proof.Transfer));err!=nil{return err}
 if err:=os.Remove(sealed);err!=nil&&!errors.Is(err,os.ErrNotExist){return err}
 return nil
}
