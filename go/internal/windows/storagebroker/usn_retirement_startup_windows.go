// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import(
 "errors"
 "os"
 "path/filepath"
 "strings"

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
