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

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

// AcknowledgedPoolReclamation is a read-only custody proof derived from
// the installed lane and the actual durable ACK. It never accepts an
// arbitrary path or a caller-reported byte count as reclamation authority.
// Native path admission and exclusion of concurrent mutation remain
// requirements for the authority that consumes this proof.
type AcknowledgedPoolReclamation struct{
 GenerationID string
 Transfer transportgeneration.TransferResult
 Active,Delivered bool
}

// InspectAcknowledgedPoolReclamation verifies the closed receipt's
// binding to the installed source spool, exact ACK and all surviving
// payload artifacts. An interrupted delivered tombstone can contain a
// subset, but an active generation must be complete and signed.
func InspectAcknowledgedPoolReclamation(ctx context.Context,pool,sourceID string,lane IndependentPoolLane,id string)(AcknowledgedPoolReclamation,error){
 var zero AcknowledgedPoolReclamation
 if ctx==nil||!independentClaimSafeID(id)||lane.ID==""||sourceID==""{return zero,errors.New("FI pool reclamation proof identity invalid")}
 if err:=ctx.Err();err!=nil{return zero,err}
 if err:=verifyIndependentClaimRoots(lane.Spool,lane.ClaimRoot);err!=nil{return zero,err}
 if err:=verifyIndependentPoolRoots(lane.ClaimRoot,pool);err!=nil{return zero,err}
 w:=IndependentPoolWork{ClaimRoot:lane.ClaimRoot,GenerationID:id}
 dir,c,receipt,err:=verifyClosedPoolWork(w,sourceID)
 if err!=nil{return zero,err}
 physical,err:=spool.PhysicalSpoolDir(lane.Spool)
 if err!=nil{return zero,err}
 if c.ProducerSpool!=physical{return zero,errors.New("FI pool reclamation receipt belongs to another producer spool")}
 ack,err:=readIndependentDelivery(dir,c)
 if err!=nil{return zero,err}
 if ack.Transfer!=receipt.Transfer{return zero,errors.New("FI pool reclamation ACK does not match transfer")}
 out:=AcknowledgedPoolReclamation{GenerationID:id,Transfer:receipt.Transfer}
 for _,entry:=range []struct{name string;exists *bool}{
  {"generation-"+id,&out.Active},{poolDeliveredPrefix+id,&out.Delivered},
 }{
  path:=filepath.Join(pool,entry.name)
  info,err:=os.Lstat(path)
  if errors.Is(err,os.ErrNotExist){continue}
  if err!=nil{return zero,err}
  if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return zero,errors.New("FI pool reclamation object is not a real directory")}
  *entry.exists=true
 }
 if out.Active&&out.Delivered{return zero,errors.New("FI pool reclamation aliases conflict")}
 if out.Active{
  p,err:=transportgeneration.LoadSealedGeneration(filepath.Join(pool,"generation-"+id))
  if err!=nil{return zero,err}
  if err:=verifyIndependentSealedMembership(ctx,c,p);err!=nil{return zero,err}
  transfer,err:=transportgeneration.WritePublishedGeneration(io.Discard,p)
  if err!=nil{return zero,err}
  if transfer!=out.Transfer{return zero,errors.New("FI pool reclamation signed transfer differs")}
 }
 if out.Delivered{
  path:=filepath.Join(pool,poolDeliveredPrefix+id)
  allowed:=map[string]poolOriginalArtifact{}
  for _,a:=range poolTransferArtifacts(out.Transfer){allowed[a.name]=a}
  entries,err:=os.ReadDir(path)
  if err!=nil{return zero,err}
  for _,e:=range entries{
   if err:=ctx.Err();err!=nil{return zero,err}
   a,ok:=allowed[e.Name()]
   if !ok||!e.Type().IsRegular(){return zero,fmt.Errorf("FI unreviewed delivered artifact %q",e.Name())}
   if _,err:=verifyPoolOriginal(filepath.Join(path,e.Name()),a);err!=nil{return zero,err}
  }
 }
 return out,nil
}
