// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import(
 "context"
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportsender"
)

const telemetryReclaimLane="sender-telemetry"

func telemetryPayloadFootprint(w ficustody.TelemetryReclaimFootprint)(ficustody.ReclamationFootprint,error){
 var out ficustody.ReclamationFootprint
 h:=sha256.New()
 for _,f:=range []ficustody.ReclamationFootprint{w.RetiredSource,w.Sealed}{
  if f.Identity==""{if f.Bytes!=0{return out,ficustody.ErrReclamationProof};continue}
  if f.Bytes>^uint64(0)-out.Bytes{return out,ficustody.ErrReclamationProof}
  out.Bytes+=f.Bytes
  h.Write([]byte(f.Identity))
  out.Identity="present"
 }
 if out.Identity!=""{out.Identity=hex.EncodeToString(h.Sum(nil))}
 return out,nil
}

func reclaimTelemetryPayload(ctx context.Context,a *ficustody.StorageAccounting,c StartupConfig,w ficustody.BoundedRootWitness,id string)error{
 if ctx==nil||a==nil||!c.SharedSpillover||w.Spec.Path!=c.Placement.Anchor{return ficustody.ErrAccountingAccess}
 root:=strings.ToLower(w.Identity.FinalPath)
 return ficustody.WithPinnedTelemetryReclamation(c.Placement,c.Writers,w,func(paths ficustody.TelemetryPublicationPaths,claim,sealed ficustody.IndependentObjectWitness)error{
  route:=transportsender.TelemetrySealRoute{Spool:paths.Spool,ClaimRoot:paths.ClaimRoot,Sealed:paths.Sealed}
  measure:=func()(ficustody.TelemetryReclaimFootprint,error){return ficustody.MeasureTelemetryRetirement(ctx,paths,claim,sealed,id,16384)}
  var witness ficustody.TelemetryReclaimFootprint
  _,err:=a.ReclaimVerifiedObject(ctx,root,id,ficustody.VerifiedReclamation{
   Inspect:func(_ context.Context,_,_ string)(ficustody.ReclamationFootprint,error){
    before,err:=measure();if err!=nil{return ficustody.ReclamationFootprint{},err}
    proof,err:=transportsender.InspectTelemetryRetirement(ctx,route,c.SourceID,id)
    if err!=nil{return ficustody.ReclamationFootprint{},err}
    after,err:=measure()
    if err!=nil||before!=after||proof.RetiredSource!=(after.RetiredSource.Identity!="")||proof.Sealed!=(after.Sealed.Identity!=""){return ficustody.ReclamationFootprint{},errors.Join(err,ficustody.ErrReclamationProof)}
    witness=after
    return telemetryPayloadFootprint(after)
   },
   Reclaim:func(_ context.Context,_,_ string,before ficustody.ReclamationFootprint)error{
    current,err:=measure()
    f,e:=telemetryPayloadFootprint(current)
    if err!=nil||e!=nil||current!=witness||f!=before{return errors.Join(err,e,ficustody.ErrReclamationProof)}
    return transportsender.ReclaimTelemetryPayload(ctx,route,c.SourceID,id)
   },
   VerifyAbsent:func(_ context.Context,_,_ string)error{
    after,err:=measure()
    if err!=nil||after!=(ficustody.TelemetryReclaimFootprint{Receipts:witness.Receipts}){return errors.Join(err,ficustody.ErrReclamationProof)}
    return nil
   },
  })
  return err
 })
}
