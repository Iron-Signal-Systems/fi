// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import(
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "os"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
 "golang.org/x/sys/windows"
)

// ReadVerifiedObservationArchive is the independent governed reader's
// read-only alternative to original working files. Missing protected
// receipt is the only clean absence. An existing receipt with missing,
// changed or inaccessible payload is a fault, never a raw fallback.
// The caller retains its own observation cursor and release contract.
func ReadVerifiedObservationArchive(ctx context.Context,c StartupConfig,working ficustody.BoundedRootWitness,before usncapture.Cursor)(group usncapture.ArchivedObservationGroup,ok bool,retErr error){
 var zero usncapture.ArchivedObservationGroup
 if ctx==nil{return zero,false,ficustody.ErrAccountingAccess}
 guard,err:=ficustody.AcquireBoundedCleanupReadGuard(ctx,working,c.Writers)
 if err!=nil{return zero,false,err}
 defer func(){if err:=guard.Close();err!=nil{group=zero;ok=false;retErr=errors.Join(retErr,err)}}()
 return readVerifiedObservationArchiveGuarded(ctx,c,working,before)
}

// ReadCommittedObservationInput selects archive or working custody while
// holding one native shared cleanup guard across the entire selection.
// Caller may use the guarded variant ONLY during admitted startup replay.
func ReadCommittedObservationInput(ctx context.Context,c StartupConfig,working ficustody.BoundedRootWitness,before usncapture.Cursor)(out usncapture.ObservationInput,retErr error){
 if ctx==nil{return out,ficustody.ErrAccountingAccess}
 guard,err:=ficustody.AcquireBoundedCleanupReadGuard(ctx,working,c.Writers)
 if err!=nil{return out,err}
 defer func(){if err:=guard.Close();err!=nil{out=usncapture.ObservationInput{};retErr=errors.Join(retErr,err)}}()
 return ReadCommittedObservationInputGuarded(ctx,c,working,before)
}

// ReadCommittedObservationInputGuarded requires the caller to retain its
// startup shared cleanup guard for this exact working root.
func ReadCommittedObservationInputGuarded(ctx context.Context,c StartupConfig,working ficustody.BoundedRootWitness,before usncapture.Cursor)(usncapture.ObservationInput,error){
 return readCommittedObservationInputForRole(ctx,c,working,before,false)
}

// Authority-only stopped-service recovery. No producer impersonation,
// cursor mutation, accounting credit or nested cleanup lock.
func readAuthorityObservationInputGuarded(ctx context.Context,c StartupConfig,working ficustody.BoundedRootWitness,before usncapture.Cursor)(usncapture.ObservationInput,error){
 return readCommittedObservationInputForRole(ctx,c,working,before,true)
}
func readCommittedObservationInputForRole(ctx context.Context,c StartupConfig,working ficustody.BoundedRootWitness,before usncapture.Cursor,authority bool)(usncapture.ObservationInput,error){
 var zero usncapture.ObservationInput
 archive,ok,err:=readVerifiedObservationArchiveForRole(ctx,c,working,before,authority)
 if err!=nil{return zero,errors.Join(err,usncapture.ErrCorrupt)}
 if ok{return usncapture.NewArchivedObservationInput(archive),nil}
 peer,err:=c.Placement.Lane(working.Spec.Drive,ficustody.USNProducer)
 if err!=nil{return zero,err}
 return usncapture.ReadWorkingObservationInput(filepath.Join(peer.Producer.Capture,before.ScopeID),before)
}

func readVerifiedObservationArchiveGuarded(ctx context.Context,c StartupConfig,working ficustody.BoundedRootWitness,before usncapture.Cursor)(usncapture.ArchivedObservationGroup,bool,error){
 return readVerifiedObservationArchiveForRole(ctx,c,working,before,false)
}

func readVerifiedObservationArchiveForRole(ctx context.Context,c StartupConfig,working ficustody.BoundedRootWitness,before usncapture.Cursor,authority bool)(group usncapture.ArchivedObservationGroup,ok bool,retErr error){
 var zero usncapture.ArchivedObservationGroup
 if ctx==nil||!c.SharedSpillover||working.Spec.Role!=ficustody.BoundedWorkingRoot||c.SourceScopes[working.Spec.Drive]!=before.ScopeID||
  !strings.EqualFold(working.VolumeGUID,before.VolumeIdentity.VolumeGUID)||!strings.EqualFold(c.SourceGUIDs[working.Spec.Drive],working.VolumeGUID){return zero,false,ficustody.ErrAccountingAccess}
 if authority{
  if err:=verifyAuthorityProcessState(windows.SERVICE_RUNNING);err!=nil{return zero,false,err}
 }else if err:=ficustody.VerifyIndependentWriterIdentity(c.Writers,ficustody.GovernedObservationProducer,false);err!=nil{return zero,false,err}
 own,err:=c.Placement.Lane(working.Spec.Drive,ficustody.GovernedObservationProducer)
 if err!=nil||own.WorkingRoot!=working.Spec.Path{return zero,false,errors.Join(err,ficustody.ErrAccountingAccess)}
 peer,err:=c.Placement.Lane(working.Spec.Drive,ficustody.USNProducer)
 if err!=nil||peer.WorkingRoot!=working.Spec.Path{return zero,false,errors.Join(err,ficustody.ErrAccountingAccess)}
 source:=filepath.Join(peer.Producer.Capture,before.ScopeID)
 seed,err:=usncapture.ReadBoundedSourceSeed(source)
 if err!=nil{return zero,false,err}
 if seed.Source.ScopeID!=before.ScopeID||seed.Source.JournalID!=before.JournalID||seed.Source.VolumeIdentity!=before.VolumeIdentity||len(seed.MonitoredRoots)<2{return zero,false,ficustody.ErrReclamationProof}
 err=ficustody.WithPinnedBoundedRetirementState(working,c.Writers,func(dir string)error{
  receipt,exists,err:=lookupArchiveReceipt(dir,before,seed.WitnessSHA256)
  if err!=nil{return err}
  if !exists{return nil}
  err=ficustody.WithPinnedProtectedUSNArchive(ctx,c.Placement,c.Writers,peer,c.SourceGUIDs[c.Placement.SenderPool.Drive],receipt.Key,func(intent,payload []byte,native ficustody.IndependentObjectWitness)error{
   var e error
   group,e=decodeReceiptedObservationArchive(ctx,before,seed.WitnessSHA256,receipt,intent,payload,native)
   return e
  })
  if err!=nil{return errors.Join(err,ficustody.ErrReclamationProof)}
  ok=true
  return nil
 })
 if err!=nil{return zero,false,err}
 return group,ok,nil
}

func decodeReceiptedObservationArchive(ctx context.Context,before usncapture.Cursor,seedSHA string,r ObservationArchiveReceipt,intent,payload []byte,native ficustody.IndependentObjectWitness)(usncapture.ArchivedObservationGroup,error){
 var zero usncapture.ArchivedObservationGroup
 if err:=validateArchiveReceipt(r,before,seedSHA);err!=nil{return zero,err}
 if native!=r.Native{return zero,ficustody.ErrReclamationProof}
 raw,err:=json.Marshal(custodyRouteIntent{custodyRouteVersion,r.Key,ficustody.SpilloverDestination,r.Archive.SHA256,r.Archive.Bytes})
 if err!=nil||!bytes.Equal(raw,intent){return zero,errors.Join(err,ficustody.ErrReclamationProof)}
 return usncapture.DecodeObservationArchive(ctx,payload,r.Archive,before)
}


// Absence is only an initially absent final name with no provisional
// transaction. A receipt that vanishes during readback is corruption,
// not a reason to fall back to working evidence.
func lookupArchiveReceipt(dir string,before usncapture.Cursor,seedSHA string)(ObservationArchiveReceipt,bool,error){
 var zero ObservationArchiveReceipt
 key,err:=usncapture.ObservationArchiveKey(before)
 if err!=nil{return zero,false,err}
 path:=archiveReceiptPath(dir,key)
 if err:=routedAbsent(path+".open");err!=nil{return zero,false,errors.Join(err,ficustody.ErrReclamationProof)}
 if _,err:=os.Lstat(path);errors.Is(err,os.ErrNotExist){return zero,false,nil}else if err!=nil{return zero,false,errors.Join(err,ficustody.ErrReclamationProof)}
 receipt,err:=readArchiveReceipt(dir,before,seedSHA)
 if err!=nil{return zero,false,errors.Join(err,ficustody.ErrReclamationProof)}
 return receipt,true,nil
}
