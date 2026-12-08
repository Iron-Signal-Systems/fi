// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import(
 "context"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"

 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

// RecoverySessionResult reports only individually durably acknowledged
// local claims. A partially successful session is never all-or-nothing;
// a caller must reclaim these exact items and retry the uncompleted suffix.
type RecoverySessionResult struct{
 Offered,Accepted int
 Completed []IndependentPoolWork
 Rejected bool
}

// DeliverClosedPoolRecoverySession sends a bounded ordered set of closed
// signed generations from ONE admitted lane over an already authenticated
// stream. It does not reopen raw spool members, resign, or delete files.
// The scheduler must enable this only with a compatible receiver and
// retain exclusive lane delivery ownership for the entire session.
// Each individual ACK is persisted before advancing to the next member.
func DeliverClosedPoolRecoverySession(ctx context.Context,pool,sourceID string,works []IndependentPoolWork,stream io.ReadWriter,a *IndependentWorkingAccounting)(RecoverySessionResult,error){
 var result RecoverySessionResult
 if ctx==nil||stream==nil||len(works)<2||len(works)>transportgeneration.MaxRecoverySessionMembers{return result,errors.New("FI invalid generation recovery session")}
 if a!=nil{if err:=a.validate();err!=nil{return result,err}}
 offer:=transportgeneration.RecoverySessionOffer{Version:transportgeneration.RecoverySessionVersion,SourceID:sourceID}
 for _,w:=range works{
  if err:=ctx.Err();err!=nil{return result,err}
  if w.ClaimRoot!=works[0].ClaimRoot{return result,errors.New("FI generation recovery session mixes lanes")}
  if err:=verifyIndependentPoolRoots(w.ClaimRoot,pool);err!=nil{return result,err}
  dir,c,receipt,err:=verifyClosedPoolWork(w,sourceID)
  if err!=nil{return result,err}
  if _,err:=readIndependentDelivery(dir,c);err==nil{return result,errors.New("FI recovery session contains an acknowledged claim")}else if !errors.Is(err,os.ErrNotExist){return result,err}
  p,err:=transportgeneration.LoadSealedGeneration(filepath.Join(pool,"generation-"+w.GenerationID))
  if err!=nil{return result,err}
  m,err:=transportgeneration.OfferFromPublished(p)
  if err!=nil{return result,err}
  if m.Descriptor!=receipt.Transfer.Descriptor||m.MetadataBytes!=receipt.Transfer.MetadataBytes||m.MetadataSHA256!=receipt.Transfer.MetadataSHA256{return result,errors.New("FI recovery session offer differs from durable handoff")}
  offer.Members=append(offer.Members,m)
 }
 if _,err:=offer.Digest();err!=nil{return result,err}
 result.Offered=len(works)
 if err:=transportgeneration.WriteRecoverySessionOffer(stream,offer);err!=nil{
  if retryableTransportWriteError(err){return result,fmt.Errorf("%w: recovery session offer: %w",ErrRetryableTransport,err)}
  return result,err
 }
 d,err:=transportgeneration.ReadRecoverySessionDecision(stream)
 if err!=nil{
  if retryableAcknowledgementReadError(err){return result,fmt.Errorf("%w: recovery session decision: %w",ErrRetryableTransport,err)}
  return result,err
 }
 if err:=d.Matches(offer);err!=nil{return result,err}
 result.Accepted=d.AcceptedMembers
 if d.AcceptedMembers==0{result.Rejected=true;return result,nil}
 for _,w:=range works[:d.AcceptedMembers]{
  if err:=ctx.Err();err!=nil{return result,err}
  if _,err:=deliverClosedPoolGenerationAccounted(ctx,pool,sourceID,w,stream,a);err!=nil{return result,err}
  result.Completed=append(result.Completed,w)
 }
 return result,nil
}
