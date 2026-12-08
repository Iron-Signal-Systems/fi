// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "context"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

// Called under the exclusive cleanup guard and session recovery fence,
// after the stopped observation partition was natively inventoried.
// USN capture may continue; never perform its cleanup from this policy.
func verifyObservationPartitionRecovery(ctx context.Context,c StartupConfig,target producerRecoveryTarget)error{
 if ctx==nil||target.producer!=ficustody.GovernedObservationProducer||target.continuity||!target.five||c.Writers.GovernedObservation==""{return ficustody.ErrAccountingAccess}
 drive:=target.root.Spec.Drive
 obs,only,err:=usnRetirementObservationLane(c,drive)
 if err!=nil{return err}
 if only||obs.Producer.ID!=target.producer||obs.WorkingRoot!=target.root.Spec.Path{return ficustody.ErrAccountingAccess}
 peer,err:=c.Placement.Lane(drive,ficustody.USNProducer)
 if err!=nil{return err}
 if peer.WorkingRoot!=obs.WorkingRoot||c.SourceScopes[drive]==""||!strings.EqualFold(c.SourceGUIDs[drive],target.root.VolumeGUID){return ficustody.ErrAccountingAccess}
 layout,err:=ficustody.NewFiveProducerWindowsLayout(obs.WorkingRoot)
 if err!=nil{return err}
 for _,id:=range []ficustody.ProducerID{ficustody.USNProducer,ficustody.GovernedObservationProducer}{
  if _,err:=ficustody.InspectIndependentParent(layout,c.Writers,id,ficustody.ACLProducerParent);err!=nil{return err}
  role:=ficustody.ACLProducerState
  if id==ficustody.USNProducer{role=ficustody.ACLProducerCapture}
  leaf,err:=ficustody.InspectBoundedLeaf(layout,c.Writers,id,role)
  if err!=nil{return err}
  if leaf.FileIndex==0||leaf.VolumeSerial!=target.root.Identity.VolumeSerial||!strings.HasPrefix(strings.ToLower(leaf.FinalPath),strings.ToLower(target.root.Identity.FinalPath)+"\\"){return ficustody.ErrAccountingAccess}
 }
 scope:=c.SourceScopes[drive]
 source:=filepath.Join(peer.Producer.Capture,scope)
 state:=filepath.Join(obs.Producer.State,"observations",scope)
 seed,err:=usncapture.ReadBoundedSourceSeed(source)
 if err!=nil{return err}
 if seed.Source.ScopeID!=scope||!strings.EqualFold(seed.Source.VolumeIdentity.VolumeGUID,target.root.VolumeGUID){return ficustody.ErrAccountingAccess}
 floor,err:=ReadUSNRetirementForStartup(target.root,c.Writers,source,seed)
 if err!=nil{return err}
 if c.SharedSpillover{
  input:=&usncapture.ObservationInputReader{Read:func(before usncapture.Cursor)(usncapture.ObservationInput,error){
   return readAuthorityObservationInputGuarded(ctx,c,target.root,before)
  }}
  if floor!=nil{return ficustody.ErrReclamationProof}
  archive,err:=ReadObservationArchiveRetirementForStartup(target.root,c.Writers,seed)
  if err!=nil{return err}
  return usncapture.VerifyBoundedObservationRecoveryAtArchiveFloor(ctx,state,source,seed,input,archive)
 }
 return usncapture.VerifyBoundedObservationRecovery(ctx,state,source,seed,floor)
}
