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
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
 "golang.org/x/sys/windows"
)

const observationArchiveRetirementName="usn-observation-archive-floor.json"
const observationArchiveRetirementStage=".usn-observation-archive-floor-stage"

func archiveCursorAtOrBefore(a,b usncapture.Cursor)bool{
 x,e:=strconv.ParseUint(a.NextUSN,10,64);y,f:=strconv.ParseUint(b.NextUSN,10,64)
 b.NextUSN=a.NextUSN
 return e==nil&&f==nil&&a==b&&x<=y
}

func readObservationArchiveRetirementState(dir string,seed usncapture.BoundedSourceSeed)(*usncapture.ObservationArchiveRetirement,[]byte,error){
 if err:=routedAbsent(filepath.Join(dir,observationArchiveRetirementStage));err!=nil{return nil,nil,err}
 path:=filepath.Join(dir,observationArchiveRetirementName)
 info,err:=os.Lstat(path)
 if errors.Is(err,os.ErrNotExist){return nil,nil,nil}
 if err!=nil{return nil,nil,err}
 if !info.Mode().IsRegular()||info.Size()<=0||info.Size()>usnRetirementMaxBytes{return nil,nil,ficustody.ErrReclamationProof}
 f,err:=os.Open(path);if err!=nil{return nil,nil,err}
 opened,e:=f.Stat()
 if e!=nil||!os.SameFile(info,opened){f.Close();return nil,nil,errors.Join(e,ficustody.ErrReclamationProof)}
 raw,e:=io.ReadAll(io.LimitReader(f,usnRetirementMaxBytes+1))
 if err:=errors.Join(e,f.Close());err!=nil{return nil,nil,err}
 if int64(len(raw))!=info.Size(){return nil,nil,ficustody.ErrReclamationProof}
 var r usncapture.ObservationArchiveRetirement
 if err:=json.Unmarshal(raw,&r);err!=nil{return nil,nil,err}
 canonical,err:=json.Marshal(r)
 if err!=nil||!bytes.Equal(canonical,raw){return nil,nil,errors.Join(err,ficustody.ErrReclamationProof)}
 if err:=usncapture.ValidateObservationArchiveRetirement(r,seed.Source);err!=nil{return nil,nil,err}
 receipt,ok,err:=lookupArchiveReceipt(dir,r.Archive.Before,seed.WitnessSHA256)
 if err!=nil||!ok||receipt.SHA256!=r.ProtectedReceiptSHA256||receipt.Archive!=r.Archive{return nil,nil,errors.Join(err,ficustody.ErrReclamationProof)}
 return &r,raw,nil
}

func ReadObservationArchiveRetirementForStartup(w ficustody.BoundedRootWitness,s ficustody.IndependentWriterSIDs,seed usncapture.BoundedSourceSeed)(*usncapture.ObservationArchiveRetirement,error){
 if err:=usncapture.ValidateBoundedSourceSeed(seed);err!=nil{return nil,err}
 if len(seed.MonitoredRoots)<2||!strings.EqualFold(seed.Source.VolumeIdentity.VolumeGUID,w.VolumeGUID){return nil,ficustody.ErrAccountingAccess}
 var out *usncapture.ObservationArchiveRetirement
 err:=ficustody.WithPinnedBoundedRetirementState(w,s,func(dir string)error{
  var err error
  out,_,err=readObservationArchiveRetirementState(dir,seed)
  return err
 })
 return out,err
}

func(r *USNWorkingCleanupReader)PollObservationArchiveRetirement(apply func(usncapture.ObservationArchiveRetirement)error)error{
 if r==nil||apply==nil{return ficustody.ErrAccountingAccess}
 if time.Since(r.lastPoll)<5*time.Second{return nil}
 r.lastPoll=time.Now()
 guard,err:=ficustody.TryBoundedCleanupGuard(r.Root,r.Writers,false)
 if errors.Is(err,ficustody.ErrCleanupBusy){return nil}
 if err!=nil{return err}
 err=ficustody.WithPinnedBoundedRetirementState(r.Root,r.Writers,func(dir string)error{
  if err:=routedAbsent(filepath.Join(dir,observationArchiveRetirementStage));err!=nil{return err}
  info,err:=os.Lstat(filepath.Join(dir,observationArchiveRetirementName))
  if errors.Is(err,os.ErrNotExist)&&r.last==nil{return nil}
  if err!=nil{return err}
  if r.last!=nil&&os.SameFile(r.last,info)&&r.last.Size()==info.Size()&&r.last.ModTime()==info.ModTime(){return nil}
  f,_,err:=readObservationArchiveRetirementState(dir,r.Seed)
  if err!=nil||f==nil{return errors.Join(err,ficustody.ErrReclamationProof)}
  if err:=apply(*f);err!=nil{return err}
  r.last=info
  return nil
 })
 return errors.Join(err,guard.Close())
}

func(t *usnRetirementTransaction)stepObservationArchiveRetirement(ctx context.Context,dir string,c StartupConfig,lane ficustody.BoundedProducerLane,seed usncapture.BoundedSourceSeed,raw usncapture.RawArchiveFloor)(uint64,bool,error){
 prior,old,err:=readObservationArchiveRetirementState(dir,seed)
 if err!=nil{return 0,false,err}
 before:=seed.Source
 var reclaimed uint64
 if prior!=nil{
  if !archiveCursorAtOrBefore(prior.Archive.After,raw.After()){return 0,false,ficustody.ErrReclamationProof}
  n,err:=t.cleanupObservationArchive(ctx,dir,c,lane,seed,*prior)
  reclaimed+=n
  if err!=nil{return reclaimed,false,err}
  before=prior.Archive.After
 }
 if before==raw.After(){return reclaimed,false,nil}
 receipt,ok,err:=lookupArchiveReceipt(dir,before,seed.WitnessSHA256)
 if err!=nil||!ok||!archiveCursorAtOrBefore(receipt.Archive.After,raw.After()){return reclaimed,false,errors.Join(err,ficustody.ErrReclamationProof)}
 var next usncapture.ObservationArchiveRetirement
 ready:=false
 err=ficustody.WithPinnedProtectedUSNArchive(ctx,c.Placement,c.Writers,lane,c.SourceGUIDs[c.Placement.SenderPool.Drive],receipt.Key,func(intent,payload []byte,native ficustody.IndependentObjectWitness)error{
  if _,err:=decodeReceiptedObservationArchive(ctx,before,seed.WitnessSHA256,receipt,intent,payload,native);err!=nil{return err}
  var err error
  next,ready,err=usncapture.PrepareObservationArchiveRetirement(ctx,t.source,t.state,seed.Source,prior,receipt.Archive,receipt.SHA256,payload,t.verify)
  if err!=nil||!ready{return err}
  return t.publishObservationArchiveRetirement(dir,old,next,seed)
 })
 if err!=nil||!ready{return reclaimed,false,err}
 n,err:=t.cleanupObservationArchive(ctx,dir,c,lane,seed,next)
 return reclaimed+n,true,err
}

// Committed observation floor authorizes removal of just the two exact
// files. Recover either interrupted deletion without returning credit
// twice; immutable receipt stays in authority metadata for floor checks.
func(t *usnRetirementTransaction)cleanupObservationArchive(ctx context.Context,dir string,c StartupConfig,lane ficustody.BoundedProducerLane,seed usncapture.BoundedSourceSeed,r usncapture.ObservationArchiveRetirement)(uint64,error){
 receipt,ok,err:=lookupArchiveReceipt(dir,r.Archive.Before,seed.WitnessSHA256)
 if err!=nil||!ok||receipt.SHA256!=r.ProtectedReceiptSHA256||receipt.Archive!=r.Archive{return 0,errors.Join(err,ficustody.ErrReclamationProof)}
 guid:=c.SourceGUIDs[c.Placement.SenderPool.Drive]
 admitted,err:=ficustody.InspectProducerSpillover(c.Placement,c.Writers,lane,guid)
 if err!=nil{return 0,err}
 rootID:=strings.ToLower(admitted.Partition.FinalPath)
 intent,err:=json.Marshal(custodyRouteIntent{custodyRouteVersion,receipt.Key,ficustody.SpilloverDestination,receipt.Archive.SHA256,receipt.Archive.Bytes})
 if err!=nil{return 0,err}
 sum:=sha256.Sum256(intent)
 prefix:=".fi-route-"+receipt.Key
 var reclaimed uint64
 for _,f:=range []struct{name,sha string;size,index uint64}{
  {prefix+".payload",receipt.Archive.SHA256,receipt.Archive.Bytes,receipt.Native.FileIndex},
  {prefix+".json",hex.EncodeToString(sum[:]),uint64(len(intent)),0},
 }{
  id:=strings.TrimPrefix(f.name,".")
  n,err:=t.a.ReclaimVerifiedObject(ctx,rootID,id,ficustody.VerifiedReclamation{
   Inspect:func(ctx context.Context,root,obj string)(ficustody.ReclamationFootprint,error){
    if root!=rootID||obj!=id{return ficustody.ReclamationFootprint{},ficustody.ErrAccountingAccess}
    return ficustody.MeasureProtectedUSNArchiveFile(ctx,c.Placement,c.Writers,lane,guid,f.name,f.sha,f.size,f.index)
   },
   Reclaim:func(ctx context.Context,root,obj string,w ficustody.ReclamationFootprint)error{
    if root!=rootID||obj!=id{return ficustody.ErrAccountingAccess}
    return ficustody.DeleteProtectedUSNArchiveFile(ctx,c.Placement,c.Writers,lane,guid,f.name,f.sha,f.size,f.index,w)
   },
  })
  reclaimed+=n
  if err!=nil{return reclaimed,err}
 }
 return reclaimed,nil
}

func(t *usnRetirementTransaction)publishObservationArchiveRetirement(dir string,old []byte,r usncapture.ObservationArchiveRetirement,seed usncapture.BoundedSourceSeed)error{
 if err:=usncapture.ValidateObservationArchiveRetirement(r,seed.Source);err!=nil{return err}
 raw,err:=json.Marshal(r)
 if err!=nil||len(raw)>usnRetirementMaxBytes{return errors.Join(err,ficustody.ErrReclamationProof)}
 res,err:=t.a.ReserveRetirementMetadata(t.metadataRootID(),strings.ToLower(t.working.VolumeGUID),uint64(len(raw)))
 if err!=nil{return err}
 poison:=func(e error)error{return errors.Join(e,t.a.PoisonRoot(t.metadataRootID()))}
 stage,path:=filepath.Join(dir,observationArchiveRetirementStage),filepath.Join(dir,observationArchiveRetirementName)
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
 got,actual,err:=readObservationArchiveRetirementState(dir,seed)
 if err!=nil||got==nil||got.SHA256!=r.SHA256||!bytes.Equal(raw,actual){return poison(errors.Join(err,ficustody.ErrReclamationProof))}
 if err:=res.Finish(uint64(len(raw)));err!=nil{return poison(err)}
 if len(old)>0{if err:=t.a.CreditVerifiedReclamation(t.metadataRootID(),uint64(len(old)));err!=nil{return poison(err)}}
 return nil
}
