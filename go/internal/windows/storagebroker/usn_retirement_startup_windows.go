// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import(
 "errors"
 "os"
 "path/filepath"
 "strings"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

// ReadUSNRetirementForStartup admits only the fixed authority state on the
// same native working volume. Automatic deletion must remain disabled until
// source owners adopt floors safely during live operation.
func ReadUSNRetirementForStartup(w ficustody.BoundedRootWitness,s ficustody.IndependentWriterSIDs,source string,seed usncapture.BoundedSourceSeed)(*usncapture.BoundedRetirementRecord,error){
 if err:=usncapture.ValidateBoundedSourceSeed(seed);err!=nil{return nil,err}
 if !strings.EqualFold(seed.Source.VolumeIdentity.VolumeGUID,w.VolumeGUID){return nil,ficustody.ErrAccountingAccess}
 layout,err:=ficustody.NewFourProducerWindowsLayout(w.Spec.Path)
 if s.GovernedObservation!=""{layout,err=ficustody.NewFiveProducerWindowsLayout(w.Spec.Path)}
 if err!=nil{return nil,err}
 lane,err:=layout.Producer(ficustody.USNProducer)
 if err!=nil{return nil,err}
 if source!=filepath.Join(lane.Capture,seed.Source.ScopeID){return nil,ficustody.ErrAccountingAccess}
 var out *usncapture.BoundedRetirementRecord
 err=ficustody.WithPinnedBoundedRetirementState(w,s,func(dir string)error{
  if _,err:=os.Lstat(filepath.Join(dir,usnRetirementStageName));!errors.Is(err,os.ErrNotExist){return errors.Join(err,ficustody.ErrReclamationProof)}
  path:=filepath.Join(dir,usnRetirementStateName)
  r,err:=usncapture.ReadBoundedRetirementRecord(source,path)
  if errors.Is(err,os.ErrNotExist){
   // Only an absent authority file is an empty floor. Missing referenced
   // source evidence during verification is corruption, not absence.
   if _,statErr:=os.Lstat(path);errors.Is(statErr,os.ErrNotExist){return nil}
  }
  if err!=nil{return err}
  remaining,err:=usncapture.RemainingBoundedRetirementFiles(source,r)
  if err!=nil||len(remaining)!=0{return errors.Join(err,usncapture.ErrRetentionNotAuthorized)}
  out=&r
  return nil
 })
 return out,err
}


// USNWorkingCleanupReader belongs to one runtime lane. The startup floor
// has already been fully verified; live reads only run on a changed
// atomic authority file. The shared guard excludes concurrent cleanup
// for the duration of validation/adoption, not normal collection.
type USNWorkingCleanupReader struct{
 Root ficustody.BoundedRootWitness
 Writers ficustody.IndependentWriterSIDs
 Source string
 Seed usncapture.BoundedSourceSeed
 last os.FileInfo
 lastPoll time.Time
}
func(r *USNWorkingCleanupReader)Poll(apply func(usncapture.BoundedRetirementRecord)error)error{
 if r==nil||apply==nil{return ficustody.ErrAccountingAccess}
 if time.Since(r.lastPoll)<5*time.Second{return nil}
 r.lastPoll=time.Now()
 guard,err:=ficustody.TryBoundedCleanupGuard(r.Root,r.Writers,false)
 if errors.Is(err,ficustody.ErrCleanupBusy){return nil}
 if err!=nil{return err}
 err=ficustody.WithPinnedBoundedRetirementState(r.Root,r.Writers,func(dir string)error{
  path:=filepath.Join(dir,usnRetirementStateName)
  if _,err:=os.Lstat(filepath.Join(dir,usnRetirementStageName));!errors.Is(err,os.ErrNotExist){return errors.Join(err,ficustody.ErrReclamationProof)}
  info,err:=os.Lstat(path)
  if errors.Is(err,os.ErrNotExist)&&r.last==nil{return nil}
  if err!=nil{return err}
  if !info.Mode().IsRegular(){return ficustody.ErrReclamationProof}
  if r.last!=nil&&os.SameFile(r.last,info)&&r.last.Size()==info.Size()&&r.last.ModTime()==info.ModTime(){return nil}
  if !strings.EqualFold(r.Seed.Source.VolumeIdentity.VolumeGUID,r.Root.VolumeGUID){return ficustody.ErrAccountingAccess}
  layout,err:=ficustody.NewFourProducerWindowsLayout(r.Root.Spec.Path)
  if r.Writers.GovernedObservation!=""{layout,err=ficustody.NewFiveProducerWindowsLayout(r.Root.Spec.Path)}
  if err!=nil{return err}
  lane,err:=layout.Producer(ficustody.USNProducer)
  if err!=nil{return err}
  if r.Source!=filepath.Join(lane.Capture,r.Seed.Source.ScopeID){return ficustody.ErrAccountingAccess}
  floor,err:=usncapture.ReadBoundedWorkingCleanupRecord(r.Source,path)
  if err!=nil{return err}
  if err:=apply(floor);err!=nil{return err}
  r.last=info
  return nil
 })
 return errors.Join(err,guard.Close())
}


const rawArchiveFloorName="usn-raw-archive-floor.json"
const rawArchiveFloorStageName=".usn-raw-archive-floor-stage"

// ReadRawArchiveFloorForStartup checks the source-only boundary. The
// authority startup recovery must already have checked protected custody
// and completed exact native cleanup. The observation service does not
// adopt this boundary.
func ReadRawArchiveFloorForStartup(w ficustody.BoundedRootWitness,s ficustody.IndependentWriterSIDs,source string,seed usncapture.BoundedSourceSeed)(*usncapture.RawArchiveFloor,error){
 if err:=usncapture.ValidateBoundedSourceSeed(seed);err!=nil{return nil,err}
 if !strings.EqualFold(seed.Source.VolumeIdentity.VolumeGUID,w.VolumeGUID){return nil,ficustody.ErrAccountingAccess}
 layout,err:=ficustody.NewFiveProducerWindowsLayout(w.Spec.Path)
 if err!=nil{return nil,err}
 lane,err:=layout.Producer(ficustody.USNProducer)
 if err!=nil{return nil,err}
 if source!=filepath.Join(lane.Capture,seed.Source.ScopeID){return nil,ficustody.ErrAccountingAccess}
 var out *usncapture.RawArchiveFloor
 err=ficustody.WithPinnedBoundedRetirementState(w,s,func(dir string)error{
  r,_,err:=readRawArchiveFloorState(dir,source,true)
  if err!=nil||r==nil{return err}
  remaining,err:=usncapture.RemainingRawArchiveFiles(source,*r)
  if err!=nil||len(remaining)!=0{return errors.Join(err,ficustody.ErrReclamationProof)}
  out=r
  return nil
 })
 return out,err
}
func readRawArchiveFloorState(dir,source string,history bool)(*usncapture.RawArchiveFloor,[]byte,error){
 if err:=routedAbsent(filepath.Join(dir,rawArchiveFloorStageName));err!=nil{return nil,nil,err}
 path:=filepath.Join(dir,rawArchiveFloorName)
 info,err:=os.Lstat(path)
 if errors.Is(err,os.ErrNotExist){return nil,nil,nil}
 if err!=nil{return nil,nil,err}
 if !info.Mode().IsRegular()||info.Size()<=0||info.Size()>usnRetirementMaxBytes{return nil,nil,ficustody.ErrReclamationProof}
 r,err:=usncapture.ReadRawArchiveFloor(source,path,history)
 if err!=nil{return nil,nil,err}
 raw,err:=r.Encoded()
 if err!=nil||int64(len(raw))!=info.Size(){return nil,nil,errors.Join(err,ficustody.ErrReclamationProof)}
 return &r,raw,nil
}
func(r *USNWorkingCleanupReader)PollRawArchive(apply func(usncapture.RawArchiveFloor)error)error{
 if r==nil||apply==nil{return ficustody.ErrAccountingAccess}
 if time.Since(r.lastPoll)<5*time.Second{return nil}
 r.lastPoll=time.Now()
 guard,err:=ficustody.TryBoundedCleanupGuard(r.Root,r.Writers,false)
 if errors.Is(err,ficustody.ErrCleanupBusy){return nil}
 if err!=nil{return err}
 err=ficustody.WithPinnedBoundedRetirementState(r.Root,r.Writers,func(dir string)error{
  if err:=routedAbsent(filepath.Join(dir,rawArchiveFloorStageName));err!=nil{return err}
  path:=filepath.Join(dir,rawArchiveFloorName)
  info,err:=os.Lstat(path)
  if errors.Is(err,os.ErrNotExist)&&r.last==nil{return nil}
  if err!=nil{return err}
  if r.last!=nil&&os.SameFile(r.last,info)&&r.last.Size()==info.Size()&&r.last.ModTime()==info.ModTime(){return nil}
  f,_,err:=readRawArchiveFloorState(dir,r.Source,false)
  if err!=nil{return err}
  if f==nil{return ficustody.ErrReclamationProof}
  if err:=apply(*f);err!=nil{return err}
  r.last=info
  return nil
 })
 return errors.Join(err,guard.Close())
}
