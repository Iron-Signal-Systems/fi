// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import(
 "bytes"
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"
 "os"
 "path/filepath"
 "strconv"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
 "golang.org/x/sys/windows"
)

const observationArchiveReceiptVersion="fi-authority-observation-archive/2"
const maxObservationArchiveReceiptBytes=32<<10

// ObservationArchiveReceipt is a local authority witness, not a sender
// ACK, consumer checkpoint or retirement floor. In particular, native
// archive content MUST be revalidated under a pin before future use.
// Only the authority-controlled replacement may be named here.
type ObservationArchiveReceipt struct{
 Version string
 Key string
 SourceSeedSHA256 string
 Archive usncapture.ObservationArchiveWitness
 Native ficustody.IndependentObjectWitness
 SHA256 string
}

func archiveReceiptDigest(r ObservationArchiveReceipt)(string,error){
 r.SHA256=""
 raw,err:=json.Marshal(r)
 if err!=nil{return "",err}
 sum:=sha256.Sum256(raw)
 return hex.EncodeToString(sum[:]),nil
}
func archiveReceiptHash(s string)bool{
 b,err:=hex.DecodeString(s)
 return err==nil&&len(b)==32&&hex.EncodeToString(b)==s
}

func validateArchiveReceipt(r ObservationArchiveReceipt,before usncapture.Cursor,seedSHA string)error{
 key,err:=usncapture.ObservationArchiveKey(before)
 if err!=nil{return err}
 w:=r.Archive
 after:=w.After
 next,err:=strconv.ParseUint(after.NextUSN,10,64)
 if err!=nil{return err}
 start,err:=strconv.ParseUint(before.NextUSN,10,64)
 if err!=nil{return err}
 normalized:=after;normalized.NextUSN=before.NextUSN
 if r.Version!=observationArchiveReceiptVersion||r.Key!=key||r.SourceSeedSHA256!=seedSHA||!archiveReceiptHash(seedSHA)||
  w.Version!="fi-usn-observation-archive/1"||w.Before!=before||normalized!=before||next<=start||strconv.FormatUint(next,10)!=after.NextUSN||
  !archiveReceiptHash(w.SourceReceiptSHA256)||!archiveReceiptHash(w.SHA256)||w.Bytes==0||w.Bytes>512<<20||
  r.Native.FileIndex==0||!strings.HasPrefix(strings.ToLower(r.Native.FinalPath),`\\?\volume{`)||
  !strings.HasSuffix(strings.ToLower(r.Native.FinalPath),`\`+ficustody.ProtectedUSNArchiveDirectoryName+`\.fi-route-`+key+".payload"){return ficustody.ErrReclamationProof}
 digest,err:=archiveReceiptDigest(r)
 if err!=nil||r.SHA256!=digest{return errors.Join(err,ficustody.ErrReclamationProof)}
 return nil
}
func newArchiveReceipt(v verifiedObservationArchive,seed usncapture.BoundedSourceSeed)(ObservationArchiveReceipt,error){
 r:=ObservationArchiveReceipt{Version:observationArchiveReceiptVersion,Key:v.Key,SourceSeedSHA256:seed.WitnessSHA256,Archive:v.Witness,Native:v.Native}
 var err error
 r.SHA256,err=archiveReceiptDigest(r)
 if err!=nil{return ObservationArchiveReceipt{},err}
 if err:=validateArchiveReceipt(r,v.Witness.Before,seed.WitnessSHA256);err!=nil{return ObservationArchiveReceipt{},err}
 return r,nil
}
func archiveReceiptPath(dir,key string)string{return filepath.Join(dir,"usn-archive-"+key+".json")}

// Read only the exact immutable canonical receipt. Caller must have
// admitted and pinned the protected authority directory.
func readArchiveReceipt(dir string,before usncapture.Cursor,seedSHA string)(ObservationArchiveReceipt,error){
 var r ObservationArchiveReceipt
 key,err:=usncapture.ObservationArchiveKey(before)
 if err!=nil{return r,err}
 path:=archiveReceiptPath(dir,key)
 if err:=routedAbsent(path+".open");err!=nil{return r,err}
 info,err:=os.Lstat(path)
 if err!=nil{return r,err}
 if !info.Mode().IsRegular()||info.Size()<=0||info.Size()>maxObservationArchiveReceiptBytes{return r,ficustody.ErrReclamationProof}
 f,err:=os.Open(path);if err!=nil{return r,err}
 defer f.Close()
 opened,err:=f.Stat()
 if err!=nil||!os.SameFile(info,opened){return r,errors.Join(err,ficustody.ErrReclamationProof)}
 raw,err:=io.ReadAll(io.LimitReader(f,maxObservationArchiveReceiptBytes+1))
 if err!=nil||len(raw)>maxObservationArchiveReceiptBytes||int64(len(raw))!=info.Size(){return r,errors.Join(err,ficustody.ErrReclamationProof)}
 if err:=json.Unmarshal(raw,&r);err!=nil{return r,err}
 canonical,err:=json.Marshal(r)
 if err!=nil||!bytes.Equal(raw,canonical){return r,errors.Join(err,ficustody.ErrReclamationProof)}
 if err:=validateArchiveReceipt(r,before,seedSHA);err!=nil{return ObservationArchiveReceipt{},err}
 return r,nil
}

// Called under the exclusive native cleanup guard, with the authority
// state directory and verified original archive pinned. The metadata
// ledger charges the immutable receipt once. An ambiguous write retains
// its reservation and poisons the affected metadata root.
func publishArchiveReceipt(a *ficustody.StorageAccounting,working ficustody.BoundedRootWitness,dir string,r ObservationArchiveReceipt)error{
 if a==nil||!filepath.IsAbs(dir){return ficustody.ErrAccountingAccess}
 if err:=validateArchiveReceipt(r,r.Archive.Before,r.SourceSeedSHA256);err!=nil{return err}
 root:=strings.ToLower(working.Identity.FinalPath)
 poison:=func(e error)error{return errors.Join(e,a.PoisonRoot(root))}
 prior,err:=readArchiveReceipt(dir,r.Archive.Before,r.SourceSeedSHA256)
 if err==nil{
  if prior!=r{return poison(ficustody.ErrReclamationProof)}
  return nil
 }
 if !errors.Is(err,os.ErrNotExist){return poison(err)}
 raw,err:=json.Marshal(r)
 if err!=nil||len(raw)>maxObservationArchiveReceiptBytes{return errors.Join(err,ficustody.ErrReclamationProof)}
 reservation,err:=a.ReserveRetirementMetadata(root,strings.ToLower(working.VolumeGUID),uint64(len(raw)))
 if err!=nil{return err}
 if err:=routedWriteNew(archiveReceiptPath(dir,r.Key),raw);err!=nil{return poison(err)}
 got,err:=readArchiveReceipt(dir,r.Archive.Before,r.SourceSeedSHA256)
 if err!=nil||got!=r{return poison(errors.Join(err,ficustody.ErrReclamationProof))}
 if err:=reservation.Finish(uint64(len(raw)));err!=nil{return poison(err)}
 return nil
}

// Commit only a receipt independently verified from the installed source
// and native pool, while retaining both protection scopes. No caller
// supplies archive bytes, paths or producer claims. No raw deletion,
// cursor advance or credit is performed by this transaction.
func commitObservationArchiveReceipt(ctx context.Context,a *ficustody.StorageAccounting,c StartupConfig,working ficustody.BoundedRootWitness,before usncapture.Cursor)(out ObservationArchiveReceipt,retErr error){
 if ctx==nil||a==nil||!c.SharedSpillover{return out,ficustody.ErrAccountingAccess}
 if err:=verifyAuthorityProcessState(windows.SERVICE_RUNNING);err!=nil{return out,err}
 guard,err:=ficustody.TryBoundedCleanupGuard(working,c.Writers,true)
 if err!=nil{return out,err}
 defer func(){if err:=guard.Close();err!=nil{out=ObservationArchiveReceipt{};retErr=errors.Join(retErr,err)}}()
 err=ficustody.WithPinnedBoundedRetirementState(working,c.Writers,func(dir string)error{
  // Recover a previously committed exact receipt directly from protected
  // custody, even when the producer candidate is no longer present.
  lane,err:=c.Placement.Lane(working.Spec.Drive,ficustody.USNProducer)
  if err!=nil||lane.WorkingRoot!=working.Spec.Path{return errors.Join(err,ficustody.ErrAccountingAccess)}
  if working.Spec.Role!=ficustody.BoundedWorkingRoot||c.SourceScopes[working.Spec.Drive]!=before.ScopeID||
   !strings.EqualFold(working.VolumeGUID,before.VolumeIdentity.VolumeGUID)||!strings.EqualFold(c.SourceGUIDs[working.Spec.Drive],working.VolumeGUID){return ficustody.ErrAccountingAccess}
  seed,err:=usncapture.ReadBoundedSourceSeed(filepath.Join(lane.Producer.Capture,before.ScopeID))
  if err!=nil{return err}
  if seed.Source.ScopeID!=before.ScopeID||seed.Source.JournalID!=before.JournalID||seed.Source.VolumeIdentity!=before.VolumeIdentity{return ficustody.ErrReclamationProof}
  prior,exists,err:=lookupArchiveReceipt(dir,before,seed.WitnessSHA256)
  if err!=nil{return err}
  if exists{
   return ficustody.WithPinnedProtectedUSNArchive(ctx,c.Placement,c.Writers,lane,c.SourceGUIDs[c.Placement.SenderPool.Drive],prior.Key,func(intent,payload []byte,native ficustody.IndependentObjectWitness)error{
    if _,err:=decodeReceiptedObservationArchive(ctx,before,seed.WitnessSHA256,prior,intent,payload,native);err!=nil{return err}
    out=prior
    return nil
   })
  }
  _,err=withVerifiedObservationArchiveCandidate(ctx,c,working,before,func(v verifiedObservationArchive,seed usncapture.BoundedSourceSeed,lane ficustody.BoundedProducerLane,intent,payload []byte)error{
   native,err:=copyProtectedUSNArchive(ctx,a,c,lane,v.Key,intent,payload)
   if err!=nil{return err}
   v.Native=native
   r,err:=newArchiveReceipt(v,seed)
   if err!=nil{return err}
   // Retain the protected native handle through receipt publication.
   return ficustody.WithPinnedProtectedUSNArchive(ctx,c.Placement,c.Writers,lane,c.SourceGUIDs[c.Placement.SenderPool.Drive],r.Key,func(gotIntent,gotPayload []byte,gotNative ficustody.IndependentObjectWitness)error{
    if gotNative!=r.Native||!bytes.Equal(gotIntent,intent)||!bytes.Equal(gotPayload,payload){return ficustody.ErrReclamationProof}
    if err:=publishArchiveReceipt(a,working,dir,r);err!=nil{return err}
    out=r
    return nil
   })
  })
  return err
 })
 if err!=nil{return ObservationArchiveReceipt{},err}
 return out,nil
}
