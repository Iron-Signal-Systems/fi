// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import(
 "context"
 "errors"
 "io"
 "os"
 "path/filepath"

 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

// OpenTelemetryPeer must authenticate a separately approved telemetry
// receiver. The ordinary evidence connection is not a valid substitute.
// No connection is opened during replay of an exact durable ACK.
type OpenTelemetryPeer func(context.Context)(io.ReadWriteCloser,error)

func readTelemetrySealed(ctx context.Context,r TelemetrySealRoute,c IndependentClaim)(TransportGeneration,transportgeneration.TransferResult,error){
 var zero TransportGeneration
 var transfer transportgeneration.TransferResult
 p,err:=transportgeneration.LoadSealedGeneration(filepath.Join(r.Sealed,"generation-"+c.GenerationID))
 if err!=nil{return zero,transfer,err}
 if err:=verifyIndependentSealedMembership(ctx,c,p);err!=nil{return zero,transfer,err}
 transfer,err=transportgeneration.WritePublishedGeneration(io.Discard,p)
 if err!=nil{return zero,transfer,err}
 return TransportGeneration{GenerationID:c.GenerationID,GenerationDir:p.DirectoryPath,Published:p},transfer,nil
}

// DeliverTelemetryGeneration records a matching recorded/already_recorded
// ACK against the exact existing signed bytes before any source retirement.
// Its caller owns the native telemetry lane exclusively. Nothing here
// starts a scheduler, approves a peer, or deletes source data.
func DeliverTelemetryGeneration(ctx context.Context,r TelemetrySealRoute,sourceID string,a *IndependentWorkingAccounting,open OpenTelemetryPeer)(GenerationTransportTransactionResult,error){
 var zero GenerationTransportTransactionResult
 if ctx==nil||sourceID==""||a==nil||!a.DirectPool||open==nil{return zero,errors.New("FI telemetry: delivery authority incomplete")}
 if err:=a.validate();err!=nil{return zero,err}
 if err:=ctx.Err();err!=nil{return zero,err}
 if err:=r.validate();err!=nil{return zero,err}
 dir:=independentClaimDir(r.ClaimRoot)
 c,err:=loadIndependentClaimIntent(dir)
 if err!=nil{return zero,err}
 if c.SourceID!=sourceID||!c.DirectPool{return zero,errors.New("FI telemetry: delivery claim identity differs")}
 if err:=verifyIndependentClaimSource(c,r.Spool);err!=nil{return zero,err}
 g,transfer,err:=readTelemetrySealed(ctx,r,c)
 if err!=nil{return zero,err}
 prior,err:=readIndependentDelivery(dir,c)
 if err==nil{
  if prior.Transfer!=transfer{return zero,errors.New("FI telemetry: durable acknowledgement differs from sealed transfer")}
  return GenerationTransportTransactionResult{Transfer:prior.Transfer,Acknowledgement:prior.Acknowledgement},nil
 }
 if !errors.Is(err,os.ErrNotExist){return zero,err}
 // No ACK exists, so all original source members must still exist and
 // match the telemetry kind and host before any network operation.
 if err:=verifyTelemetryClaimRecords(ctx,r.Spool,c);err!=nil{return zero,err}
 stream,err:=open(ctx)
 if err!=nil{return zero,err}
 if stream==nil{return zero,errors.New("FI telemetry: approved peer returned no transport")}
 result,sendErr:=sendGenerationVerified(stream,g)
 closeErr:=stream.Close()
 if sendErr!=nil{return result,errors.Join(sendErr,closeErr)}
 if result.Transfer!=transfer{return result,errors.New("FI telemetry: delivery transfer differs from sealed object")}
 digest,err:=independentClaimDigest(c)
 if err!=nil{return result,err}
 receipt:=independentDelivery{Version:independentDeliveryVersion,ClaimSHA256:digest,Transfer:result.Transfer,Acknowledgement:result.Acknowledgement}
 if err:=persistIndependentDeliveryAccounted(dir,c,receipt,a);err!=nil{return result,errors.Join(err,closeErr)}
 // An ACK which has committed remains authoritative even when transport
 // teardown fails. The next pass reads this exact receipt, not the peer.
 return result,closeErr
}

// RetireAcknowledgedTelemetry moves the exact acknowledged originals
// into a private completed claim, but does not delete or credit them.
// Interrupted namespace moves resume from the same acknowledged intent.
func RetireAcknowledgedTelemetry(ctx context.Context,r TelemetrySealRoute,sourceID string)(string,error){
 if ctx==nil||sourceID==""{return "",errors.New("FI telemetry: retirement identity missing")}
 if err:=r.validate();err!=nil{return "",err}
 c,err:=loadIndependentClaimIntent(independentClaimDir(r.ClaimRoot))
 if err!=nil{return "",err}
 if c.SourceID!=sourceID||!c.DirectPool{return "",errors.New("FI telemetry: retirement claim identity differs")}
 return completeIndependentClaimWithSealed(ctx,r.Spool,r.ClaimRoot,sourceID,filepath.Join(r.Sealed,"generation-"+c.GenerationID))
}

// A read-only proof for the separately authenticated native authority.
// A partially moved or partially reclaimed completed claim is allowed
// only after exact ACK and full original namespace retirement.
type TelemetryRetirementProof struct{
 GenerationID string
 Transfer transportgeneration.TransferResult
 RetiredSource,Sealed bool
}
func InspectTelemetryRetirement(ctx context.Context,r TelemetrySealRoute,sourceID,id string)(TelemetryRetirementProof,error){
 var zero TelemetryRetirementProof
 if ctx==nil||sourceID==""||!independentClaimSafeID(id){return zero,errors.New("FI telemetry: retirement proof identity missing")}
 if err:=ctx.Err();err!=nil{return zero,err}
 if err:=r.validate();err!=nil{return zero,err}
 dir:=filepath.Join(r.ClaimRoot,"completed-"+id)
 info,err:=os.Lstat(dir)
 if err!=nil||!info.IsDir()||info.Mode()&os.ModeSymlink!=0{return zero,errors.Join(err,errors.New("FI telemetry: completed claim not a real directory"))}
 c,err:=loadIndependentClaimIntent(dir)
 if err!=nil{return zero,err}
 if c.GenerationID!=id||c.SourceID!=sourceID||!c.DirectPool{return zero,errors.New("FI telemetry: completed claim differs")}
 if err:=verifyIndependentClaimSource(c,r.Spool);err!=nil{return zero,err}
 d,err:=readIndependentDelivery(dir,c)
 if err!=nil{return zero,err}
 artifacts:=poolClaimArtifacts(c)
 for _,a:=range artifacts{
  if _,err:=os.Lstat(filepath.Join(r.Spool,a.name));!errors.Is(err,os.ErrNotExist){return zero,errors.Join(err,errors.New("FI telemetry: acknowledged original remains visible"))}
 }
 out:=TelemetryRetirementProof{GenerationID:id,Transfer:d.Transfer}
 out.RetiredSource,err=inspectReclaimDirectory(filepath.Join(dir,"retired-source"),artifacts)
 if err!=nil{return zero,err}
 out.Sealed,err=inspectReclaimDirectory(filepath.Join(r.Sealed,"generation-"+id),poolTransferArtifacts(d.Transfer))
 if err!=nil{return zero,err}
 entries,err:=os.ReadDir(dir)
 if err!=nil{return zero,err}
 for _,e:=range entries{
  switch e.Name(){
  case "intent.json","acknowledgement.json":
   if !e.Type().IsRegular(){return zero,errors.New("FI telemetry: receipt not regular")}
  case "retired-source":
   if !e.IsDir()||e.Type()&os.ModeSymlink!=0{return zero,errors.New("FI telemetry: retired source not real")}
  default:return zero,errors.New("FI telemetry: foreign completed claim artifact")
  }
 }
 return out,nil
}


// ReclaimTelemetryPayload is the authority-only deletion primitive.
// The native caller must pin and measure the exact completed claim,
// verify its ACK and credit only a successfully verified disappearance.
func ReclaimTelemetryPayload(ctx context.Context,r TelemetrySealRoute,sourceID,id string)error{
 proof,err:=InspectTelemetryRetirement(ctx,r,sourceID,id)
 if err!=nil{return err}
 dir:=filepath.Join(r.ClaimRoot,"completed-"+id)
 c,err:=loadIndependentClaimIntent(dir)
 if err!=nil{return err}
 if err:=ctx.Err();err!=nil{return err}
 if err:=reclaimPoolOriginalDirectory(filepath.Join(dir,"retired-source"),poolClaimArtifacts(c));err!=nil{return err}
 if err:=ctx.Err();err!=nil{return err}
 return reclaimPoolOriginalDirectory(filepath.Join(r.Sealed,"generation-"+id),poolTransferArtifacts(proof.Transfer))
}
