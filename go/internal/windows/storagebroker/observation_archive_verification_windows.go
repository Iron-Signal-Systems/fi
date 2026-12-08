// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

type verifiedObservationArchive struct{
 Key string
 Witness usncapture.ObservationArchiveWitness
 Native ficustody.IndependentObjectWitness
}

// Authority-side readback. Derive route and expected source entirely from
// admitted configuration. Caller holds exclusive native cleanup guard;
// no producer-submitted candidate, pathname, hash or byte count is used.
// Result is a verification witness only, not yet a protected durable
// archive index or permission to delete original working evidence.
func verifyObservationArchive(ctx context.Context,c StartupConfig,working ficustody.BoundedRootWitness,before usncapture.Cursor)(verifiedObservationArchive,error){
 return verifyObservationArchivePinned(ctx,c,working,before,nil)
}

// The authority receipt publisher runs within the pinned native archive
// callback, not after its handles have been released.
func verifyObservationArchivePinned(ctx context.Context,c StartupConfig,working ficustody.BoundedRootWitness,before usncapture.Cursor,commit func(verifiedObservationArchive,usncapture.BoundedSourceSeed)error)(verifiedObservationArchive,error){
 return withVerifiedObservationArchiveCandidate(ctx,c,working,before,func(v verifiedObservationArchive,seed usncapture.BoundedSourceSeed,_ ficustody.BoundedProducerLane,_,_ []byte)error{
  if commit!=nil{return commit(v,seed)}
  return nil
 })
}

// The producer candidate is pinned throughout the authority callback.
// It is never itself the retained custody named in a durable receipt.
func withVerifiedObservationArchiveCandidate(ctx context.Context,c StartupConfig,working ficustody.BoundedRootWitness,before usncapture.Cursor,commit func(verifiedObservationArchive,usncapture.BoundedSourceSeed,ficustody.BoundedProducerLane,[]byte,[]byte)error)(verifiedObservationArchive,error){
 var zero verifiedObservationArchive
 if ctx==nil||!c.SharedSpillover||working.Spec.Role!=ficustody.BoundedWorkingRoot||c.SourceScopes[working.Spec.Drive]!=before.ScopeID||
  !strings.EqualFold(working.VolumeGUID,before.VolumeIdentity.VolumeGUID)||!strings.EqualFold(c.SourceGUIDs[working.Spec.Drive],working.VolumeGUID){return zero,ficustody.ErrAccountingAccess}
 lane,err:=c.Placement.Lane(working.Spec.Drive,ficustody.USNProducer)
 if err!=nil||lane.WorkingRoot!=working.Spec.Path{return zero,errors.Join(err,ficustody.ErrAccountingAccess)}
 key,err:=usncapture.ObservationArchiveKey(before)
 if err!=nil{return zero,err}
 source:=filepath.Join(lane.Producer.Capture,before.ScopeID)
 seed,err:=usncapture.ReadBoundedSourceSeed(source)
 if err!=nil{return zero,err}
 if seed.Source.ScopeID!=before.ScopeID||seed.Source.JournalID!=before.JournalID||seed.Source.VolumeIdentity!=before.VolumeIdentity{return zero,ficustody.ErrReclamationProof}
 var out verifiedObservationArchive
 err=ficustody.WithPinnedSpilloverEvidence(ctx,c.Placement,c.Writers,lane,c.SourceGUIDs[c.Placement.SenderPool.Drive],key,func(intent,payload []byte,native ficustody.IndependentObjectWitness)error{
  w,err:=usncapture.VerifyObservationArchiveAgainstSource(ctx,source,before,payload)
  if err!=nil{return err}
  raw,err:=json.Marshal(custodyRouteIntent{custodyRouteVersion,key,ficustody.SpilloverDestination,w.SHA256,w.Bytes})
  if err!=nil||!bytes.Equal(intent,raw){return errors.Join(err,ficustody.ErrReclamationProof)}
  out=verifiedObservationArchive{Key:key,Witness:w,Native:native}
  if commit!=nil{return commit(out,seed,lane,intent,payload)}
  return nil
 })
 if err!=nil{return zero,err}
 return out,nil
}
