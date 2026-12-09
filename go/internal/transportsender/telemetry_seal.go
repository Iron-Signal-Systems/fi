// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import(
 "bufio"
 "bytes"
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"
 "os"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/telemetrybackend"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

// This is a local preparation boundary, never a receiver routing grant.
// Only one durable telemetry claim is active. Its source stays intact
// until the separate handoff/acknowledgement authority is implemented.
type TelemetrySealRoute struct{Spool,ClaimRoot,Sealed string}
func(r TelemetrySealRoute)validate()error{
 if filepath.Base(r.Spool)!="spool"||filepath.Base(r.ClaimRoot)!="generation-raw"||filepath.Base(r.Sealed)!="sealed"||filepath.Base(filepath.Dir(r.Spool))!="telemetry"||filepath.Dir(r.Spool)!=filepath.Dir(r.ClaimRoot)||filepath.Dir(r.Spool)!=filepath.Dir(r.Sealed){return errors.New("FI telemetry: noncanonical local seal route")}
 if err:=verifyIndependentClaimRoots(r.Spool,r.ClaimRoot);err!=nil{return err}
 if err:=verifyIndependentClaimRoots(r.Spool,r.Sealed);err!=nil{return err}
 return verifyIndependentClaimRoots(r.ClaimRoot,r.Sealed)
}

// Verify typed membership against the very digest the common sealer will
// enforce. No record from another source or evidence kind may enter the
// telemetry namespace even if its manifest and release are valid.
func verifyTelemetryClaimRecords(ctx context.Context,source string,c IndependentClaim)error{
 const maxRecord=64<<10
 for _,m:=range c.Members{
  if err:=ctx.Err();err!=nil{return err}
  path:=filepath.Join(source,"batch-"+m.BatchID+".jsonl")
  f,err:=openIndependentSnapshotFile(path)
  if err!=nil{return err}
  err=func()error{
   defer f.Close()
   info,err:=f.Stat()
   if err!=nil||!info.Mode().IsRegular()||info.Size()!=m.DataBytes{return errors.Join(err,errors.New("FI telemetry: claim data size differs"))}
   h:=sha256.New()
   scan:=bufio.NewScanner(io.TeeReader(io.LimitReader(f,m.DataBytes+1),h))
   scan.Buffer(make([]byte,8192),maxRecord)
   count:=0
   for scan.Scan(){
    if err:=ctx.Err();err!=nil{return err}
    var record spool.Record
    d:=json.NewDecoder(bytes.NewReader(scan.Bytes()));d.DisallowUnknownFields()
    if err:=d.Decode(&record);err!=nil{return err}
    if err:=d.Decode(new(any));err!=io.EOF{return errors.New("FI telemetry: trailing record data")}
    if record.Version!=spool.RecordVersion||record.RecordKind!=telemetrybackend.WindowsTelemetryRecordKind||!strings.HasPrefix(record.ScopeID,"telemetry-"){return errors.New("FI telemetry: foreign record in telemetry claim")}
    var entry telemetrybackend.Entry
    d=json.NewDecoder(bytes.NewReader(record.Payload));d.UseNumber();d.DisallowUnknownFields()
    if err:=d.Decode(&entry);err!=nil{return err}
    if err:=d.Decode(new(any));err!=io.EOF{return errors.New("FI telemetry: trailing entry data")}
    if err:=telemetrybackend.ValidateEntry(entry);err!=nil{return err}
    if entry.Host!=c.SourceID{return errors.New("FI telemetry: entry source differs")}
    count++
   }
   if err:=scan.Err();err!=nil{return err}
   if count!=m.RecordCount||hex.EncodeToString(h.Sum(nil))!=m.DataSHA256{return errors.New("FI telemetry: typed claim digest differs")}
   return nil
  }()
  if err!=nil{return err}
 }
 return nil
}

// StageTelemetryGeneration uses the existing signed/zstd format and
// claim-specific compression reservation, without a raw snapshot. On
// restart the exact completed signed object is read back, never re-signed.
// Both claim and compressed bytes use the already admitted metadata root.
func StageTelemetryGeneration(ctx context.Context,r TelemetrySealRoute,cfg GenerationSealConfig,a *IndependentWorkingAccounting)(TransportGeneration,bool,error){
 var zero TransportGeneration
 if ctx==nil||cfg.SourceID==""||cfg.MaxCanonicalBytes==0||cfg.MaxEncodedBytes==0||cfg.BatchSigner==nil||cfg.BatchSigningCertificate==nil||a==nil||!a.DirectPool{return zero,false,errors.New("FI telemetry: local sealing authority incomplete")}
 if err:=a.validate();err!=nil{return zero,false,err}
 if err:=r.validate();err!=nil{return zero,false,err}
 maximum:=cfg.MaxCanonicalBytes
 if cfg.MaxEncodedBytes<maximum{maximum=cfg.MaxEncodedBytes}
 claim,found,err:=nextIndependentClaimAccounted(ctx,r.Spool,r.ClaimRoot,cfg.SourceID,maximum,nil,a)
 if err!=nil||!found{return zero,false,err}
 if !claim.DirectPool{return zero,false,errors.New("FI telemetry: non-direct claim")}
 // A committed ACK can be followed by interrupted original retirement.
 // Do not re-read missing original files or ever re-sign an ACKed claim.
 dir:=independentClaimDir(r.ClaimRoot)
 if prior,err:=readIndependentDelivery(dir,claim);err==nil{
  g,transfer,err:=readTelemetrySealed(ctx,r,claim)
  if err!=nil||transfer!=prior.Transfer{return zero,false,errors.Join(err,errors.New("FI telemetry: acknowledged generation differs"))}
  return g,true,nil
 }else if !errors.Is(err,os.ErrNotExist){return zero,false,err}
 if err:=verifyTelemetryClaimRecords(ctx,r.Spool,claim);err!=nil{return zero,false,err}
 final:=filepath.Join(r.Sealed,"generation-"+claim.GenerationID)
 readback:=func()(TransportGeneration,bool,error){
  p,err:=transportgeneration.LoadSealedGeneration(final)
  if err!=nil{return zero,false,err}
  if err:=verifyIndependentSealedMembership(ctx,claim,p);err!=nil{return zero,false,err}
  return TransportGeneration{GenerationID:claim.GenerationID,GenerationDir:p.DirectoryPath,Published:p},true,nil
 }
 if _,err:=os.Lstat(final);err==nil{return readback()}else if !errors.Is(err,os.ErrNotExist){return zero,false,err}
 err=stageDirectAccountedGeneration(ctx,r.Sealed,r.Spool,claim,maximum,a.Reserve,a.Poison,func(ctx context.Context,limit uint64)(TransportGeneration,error){
  bounded:=cfg
  bounded.MaxCanonicalBytes=limit
  bounded.MaxEncodedBytes=limit
  return SealIndependentClaimDirect(ctx,r.Spool,r.ClaimRoot,r.Sealed,bounded)
 })
 if err!=nil{return zero,false,err}
 return readback()
}
