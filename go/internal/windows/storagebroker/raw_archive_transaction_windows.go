// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import(
 "bytes"
 "context"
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

// Source archive mode cannot coexist with a full-observation working
// floor in this fresh-install candidate. An older installation must not
// be silently reinterpreted.
func(t *usnRetirementTransaction)archiveLane(dir string)(StartupConfig,ficustody.BoundedProducerLane,usncapture.BoundedSourceSeed,error){
 var c StartupConfig
 var lane ficustody.BoundedProducerLane
 var seed usncapture.BoundedSourceSeed
 if t.archiveConfig==nil{return c,lane,seed,ficustody.ErrAccountingAccess}
 c=*t.archiveConfig
 for _,name:=range []string{usnRetirementStateName,usnRetirementStageName}{
  if err:=routedAbsent(filepath.Join(dir,name));err!=nil{return c,lane,seed,err}
 }
 var err error
 lane,err=c.Placement.Lane(t.working.Spec.Drive,ficustody.USNProducer)
 if err!=nil||lane.WorkingRoot!=t.working.Spec.Path{return c,lane,seed,errors.Join(err,ficustody.ErrAccountingAccess)}
 seed,err=usncapture.ReadBoundedSourceSeed(t.source)
 if err!=nil{return c,lane,seed,err}
 if seed.Source!=t.original||len(seed.MonitoredRoots)<2||t.source!=filepath.Join(lane.Producer.Capture,seed.Source.ScopeID){return c,lane,seed,ficustody.ErrReclamationProof}
 return c,lane,seed,nil
}

// Both original working bytes and the protected archive must be
// independently verified before publishing the source-only boundary.
// Use the native working-root guard already held by the scheduler.
// Produce directly in authority custody: no extra producer-owned pool
// copy is necessary, and no additional quota is requested.
func(t *usnRetirementTransaction)stepRawArchiveGuarded(ctx context.Context,dir string)(uint64,bool,error){
 c,lane,seed,err:=t.archiveLane(dir)
 if err!=nil{return 0,false,err}
 prior,old,err:=readRawArchiveFloorState(dir,t.source,false)
 if err!=nil{return 0,false,err}
 var reclaimed uint64
 before:=seed.Source
 if prior!=nil{
  n,err:=t.cleanupRawArchiveGuarded(ctx,dir,c,lane,seed,*prior)
  reclaimed+=n
  if err!=nil{return reclaimed,false,err}
  before=prior.After()
  n,advanced,err:=t.stepObservationArchiveRetirement(ctx,dir,c,lane,seed,*prior)
  reclaimed+=n
  if err!=nil||advanced{return reclaimed,advanced,err}
 }
 caught,err:=usncapture.RetirementSourceCaughtUp(t.source,before)
 if err!=nil||caught{return reclaimed,false,err}
 receipt,exists,err:=lookupArchiveReceipt(dir,before,seed.WitnessSHA256)
 if err!=nil{return reclaimed,false,err}
 if !exists{
  payload,w,available,err:=usncapture.PrepareObservationArchive(ctx,t.source,before)
  if err!=nil||!available{return reclaimed,false,err}
  // Prove exact sender custody before committing any retained copy.
  proof,ok,err:=usncapture.PrepareRawArchiveTransfer(ctx,t.source,before,payload,t.verify)
  if err!=nil||!ok{return reclaimed,false,err}
  if proof.Archive!=w{return reclaimed,false,ficustody.ErrReclamationProof}
  key,err:=usncapture.ObservationArchiveKey(before)
  if err!=nil{return reclaimed,false,err}
  intent,err:=json.Marshal(custodyRouteIntent{custodyRouteVersion,key,ficustody.SpilloverDestination,w.SHA256,w.Bytes})
  if err!=nil{return reclaimed,false,err}
  native,err:=copyProtectedUSNArchive(ctx,t.a,c,lane,key,intent,payload)
  if err!=nil{return reclaimed,false,err}
  receipt,err=newArchiveReceipt(verifiedObservationArchive{Key:key,Witness:w,Native:native},seed)
  if err!=nil{return reclaimed,false,err}
 }
 var advanced bool
 err=ficustody.WithPinnedProtectedUSNArchive(ctx,c.Placement,c.Writers,lane,c.SourceGUIDs[c.Placement.SenderPool.Drive],receipt.Key,func(intent,payload []byte,native ficustody.IndependentObjectWitness)error{
  if _,err:=decodeReceiptedObservationArchive(ctx,before,seed.WitnessSHA256,receipt,intent,payload,native);err!=nil{return err}
  proof,ok,err:=usncapture.PrepareRawArchiveTransfer(ctx,t.source,before,payload,t.verify)
  if err!=nil||!ok{return err}
  if proof.Archive!=receipt.Archive{return ficustody.ErrReclamationProof}
  if !exists{if err:=publishArchiveReceipt(t.a,t.working,dir,receipt);err!=nil{return err}}
  next,err:=usncapture.PrepareRawArchiveFloor(ctx,t.source,prior,proof,receipt.SHA256)
  if err!=nil{return err}
  if err:=t.publishRawArchiveFloor(dir,old,next);err!=nil{return err}
  advanced=true
  n,err:=t.deleteRawArchiveFiles(ctx,next)
  reclaimed+=n
  return err
 })
 return reclaimed,advanced,err
}

// Recover a committed interrupted deletion only against its exact
// independently protected receipt. No new source floor is made here.
func(t *usnRetirementTransaction)cleanupRawArchiveGuarded(ctx context.Context,dir string,c StartupConfig,lane ficustody.BoundedProducerLane,seed usncapture.BoundedSourceSeed,r usncapture.RawArchiveFloor)(uint64,error){
 remaining,err:=usncapture.RemainingRawArchiveFiles(t.source,r)
 if err!=nil||len(remaining)==0{return 0,err}
 receipt,exists,err:=lookupArchiveReceipt(dir,r.Before(),seed.WitnessSHA256)
 if err!=nil||!exists||receipt.SHA256!=r.ProtectedReceiptSHA256||receipt.Archive!=r.Proof.Archive{return 0,errors.Join(err,ficustody.ErrReclamationProof)}
 var n uint64
 err=ficustody.WithPinnedProtectedUSNArchive(ctx,c.Placement,c.Writers,lane,c.SourceGUIDs[c.Placement.SenderPool.Drive],receipt.Key,func(intent,payload []byte,native ficustody.IndependentObjectWitness)error{
  if _,err:=decodeReceiptedObservationArchive(ctx,r.Before(),seed.WitnessSHA256,receipt,intent,payload,native);err!=nil{return err}
  var err error
  n,err=t.deleteRawArchiveFiles(ctx,r)
  return err
 })
 return n,err
}

func(t *usnRetirementTransaction)deleteRawArchiveFiles(ctx context.Context,r usncapture.RawArchiveFloor)(uint64,error){
 remaining,err:=usncapture.RemainingRawArchiveFiles(t.source,r)
 if err!=nil{return 0,err}
 n,err:=t.cleanupExactFiles(ctx,remaining)
 if err!=nil{return n,err}
 remaining,err=usncapture.RemainingRawArchiveFiles(t.source,r)
 if err!=nil||len(remaining)!=0{return n,errors.Join(err,ficustody.ErrReclamationProof)}
 return n,nil
}

// Quiescent startup revalidates every archived group under the committed
// source boundary. Do not silently accept a missing earlier archive.
func(t *usnRetirementTransaction)recoverRawArchiveGuarded(ctx context.Context,dir string)error{
 c,lane,seed,err:=t.archiveLane(dir)
 if err!=nil{return err}
 floor,_,err:=readRawArchiveFloorState(dir,t.source,true)
 if err!=nil{return err}
 if floor==nil{
  // An observation retirement floor without its predecessor source
  // archive floor is not a pristine source. Do not enable writers.
  retired,_,err:=readObservationArchiveRetirementState(dir,seed)
  if err!=nil{return err}
  if retired!=nil{return ficustody.ErrReclamationProof}
  return nil
 }
 target,err:=strconv.ParseUint(floor.After().NextUSN,10,64)
 if err!=nil{return err}
 // The compact observation boundary supersedes the retired archive
 // prefix. Recover its last deletion before reading surviving archives.
 cursor:=seed.Source
 retired,_,err:=readObservationArchiveRetirementState(dir,seed)
 if err!=nil{return err}
 if retired!=nil{
  if !archiveCursorAtOrBefore(retired.Archive.After,floor.After()){return ficustody.ErrReclamationProof}
  remaining,err:=usncapture.RemainingRawArchiveFiles(t.source,*floor)
  if err!=nil||retired.Archive.After==floor.After()&&len(remaining)!=0{return errors.Join(err,ficustody.ErrReclamationProof)}
  if _,err:=t.cleanupObservationArchive(ctx,dir,c,lane,seed,*retired);err!=nil{return err}
  cursor=retired.Archive.After
 }
 for ;cursor!=floor.After();{
  if err:=ctx.Err();err!=nil{return err}
  r,ok,err:=lookupArchiveReceipt(dir,cursor,seed.WitnessSHA256)
  if err!=nil||!ok{return errors.Join(err,ficustody.ErrReclamationProof)}
  next,err:=strconv.ParseUint(r.Archive.After.NextUSN,10,64)
  if err!=nil||next>target{return errors.Join(err,ficustody.ErrReclamationProof)}
  if cursor==floor.Before()&&(r.SHA256!=floor.ProtectedReceiptSHA256||r.Archive!=floor.Proof.Archive){return ficustody.ErrReclamationProof}
  err=ficustody.WithPinnedProtectedUSNArchive(ctx,c.Placement,c.Writers,lane,c.SourceGUIDs[c.Placement.SenderPool.Drive],r.Key,func(intent,payload []byte,native ficustody.IndependentObjectWitness)error{
   _,err:=decodeReceiptedObservationArchive(ctx,cursor,seed.WitnessSHA256,r,intent,payload,native)
   return err
  })
  if err!=nil{return err}
  cursor=r.Archive.After
 }
 _,err=t.cleanupRawArchiveGuarded(ctx,dir,c,lane,seed,*floor)
 return err
}

func(t *usnRetirementTransaction)publishRawArchiveFloor(dir string,old []byte,r usncapture.RawArchiveFloor)error{
 raw,err:=r.Encoded()
 if err!=nil{return err}
 res,err:=t.a.ReserveRetirementMetadata(t.metadataRootID(),strings.ToLower(t.working.VolumeGUID),uint64(len(raw)))
 if err!=nil{return err}
 poison:=func(e error)error{return errors.Join(e,t.a.PoisonRoot(t.metadataRootID()),t.a.PoisonRoot(t.rootID()))}
 stage,path:=filepath.Join(dir,rawArchiveFloorStageName),filepath.Join(dir,rawArchiveFloorName)
 f,err:=os.OpenFile(stage,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
 if err!=nil{return poison(err)}
 n,werr:=f.Write(raw)
 if err:=errors.Join(werr,f.Sync(),f.Close());err!=nil{return poison(err)}
 if n!=len(raw){return poison(io.ErrShortWrite)}
 from,err:=windows.UTF16PtrFromString(stage)
 if err!=nil{return poison(err)}
 to,err:=windows.UTF16PtrFromString(path)
 if err!=nil{return poison(err)}
 flags:=uint32(windows.MOVEFILE_WRITE_THROUGH)
 if len(old)>0{flags|=windows.MOVEFILE_REPLACE_EXISTING}
 if err:=windows.MoveFileEx(from,to,flags);err!=nil{return poison(err)}
 got,actual,err:=readRawArchiveFloorState(dir,t.source,false)
 if err!=nil||got==nil||got.SHA256!=r.SHA256||!bytes.Equal(raw,actual){return poison(errors.Join(err,ficustody.ErrReclamationProof))}
 if err:=res.Finish(uint64(len(raw)));err!=nil{return poison(err)}
 if len(old)>0{if err:=t.a.CreditVerifiedReclamation(t.metadataRootID(),uint64(len(old)));err!=nil{return poison(err)}}
 return nil
}
