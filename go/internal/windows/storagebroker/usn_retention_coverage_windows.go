// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "context"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportsender"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

// Bind exact installed lanes inside FIStorageAuthority. A USN group may
// never use a server collector, another native volume, or a client-chosen
// spool to establish its independent observation obligation.
// Volumes without an installed governed lane require a separate verified
// no-observation policy; do not fabricate a peer route.
// Resolve observation ownership from installed identity and placement together.
 // A missing or inconsistent fifth lane must never waive an observation dependency.
func usnRetirementObservationLane(c StartupConfig,drive string)(ficustody.BoundedProducerLane,bool,error){
 baseline,baselineErr:=c.Placement.Lane(drive,ficustody.GovernedProducer)
 observation,observationErr:=c.Placement.Lane(drive,ficustody.GovernedObservationProducer)
 five:=c.Writers.GovernedObservation!=""
 if !five{
  if observationErr==nil{return ficustody.BoundedProducerLane{},false,ficustody.ErrAccountingAccess}
  return baseline,baselineErr!=nil,nil
 }
 if (baselineErr==nil)!=(observationErr==nil){return ficustody.BoundedProducerLane{},false,ficustody.ErrAccountingAccess}
 return observation,observationErr!=nil,nil
}

func usnRetentionCoverageScopes(c StartupConfig,roots []ficustody.BoundedRootWitness,drive string)(map[usncapture.RetentionEvidenceLane]poolReclaimScope,error){
 return usnRetentionCoverageScopesForPolicy(c,roots,drive,false)
}
func usnRetentionCoverageScopesForPolicy(c StartupConfig,roots []ficustody.BoundedRootWitness,drive string,sourceOnly bool)(map[usncapture.RetentionEvidenceLane]poolReclaimScope,error){
 if len(drive)!=1||c.SourceID==""||c.SourceGUIDs[drive]==""{return nil,ficustody.ErrAccountingAccess}
 scopes:=map[usncapture.RetentionEvidenceLane]poolReclaimScope{}
 observation,only,err:=usnRetirementObservationLane(c,drive)
 if err!=nil||sourceOnly!=only{return nil,ficustody.ErrAccountingAccess}
 for _,role:=range []struct{lane usncapture.RetentionEvidenceLane;producer ficustody.ProducerID}{
  {usncapture.RetentionSourceLane,ficustody.USNProducer},
  {usncapture.RetentionObservationLane,observation.Producer.ID},
 }{
  if role.lane==usncapture.RetentionObservationLane&&sourceOnly{continue}
  s,err:=newPoolReclaimScope(c,roots,c.SourceID,drive+"-"+string(role.producer))
  if err!=nil{return nil,err}
  if s.lane.Producer.ID!=role.producer||s.lane.Drive!=drive||!strings.EqualFold(s.working.VolumeGUID,c.SourceGUIDs[drive]){return nil,ficustody.ErrAccountingAccess}
  scopes[role.lane]=s
 }
 return scopes,nil
}

func sameCoverageRoot(a,b ficustody.BoundedRootWitness)bool{
 return a.Spec==b.Spec&&strings.EqualFold(a.VolumeGUID,b.VolumeGUID)&&a.Identity.FileIndex!=0&&a.Identity.FileIndex==b.Identity.FileIndex&&
  a.Identity.VolumeSerial==b.Identity.VolumeSerial&&a.Identity.ACLSHA256==b.Identity.ACLSHA256&&strings.EqualFold(a.Identity.FinalPath,b.Identity.FinalPath)
}

func(s poolReclaimScope) verifyRetentionRoots()error{
 working,err:=ficustody.AdmitBoundedAccountingRoot(s.working.Spec,s.writers,s.working.VolumeGUID)
 if err!=nil{return err}
 pool,err:=ficustody.AdmitBoundedAccountingRoot(s.pool.Spec,s.writers,s.pool.VolumeGUID)
 if err!=nil{return err}
 if !sameCoverageRoot(working,s.working)||!sameCoverageRoot(pool,s.pool){return ficustody.ErrReclamationProof}
 layout,err:=ficustody.NewFourProducerWindowsLayout(s.lane.WorkingRoot)
 if s.writers.GovernedObservation!=""{layout,err=ficustody.NewFiveProducerWindowsLayout(s.lane.WorkingRoot)}
 if err!=nil{return err}
 frozen,err:=ficustody.InspectBoundedLeaf(layout,s.writers,s.lane.Producer.ID,ficustody.ACLSenderFrozen)
 if err!=nil{return err}
 if frozen.FileIndex==0||frozen.VolumeSerial!=working.Identity.VolumeSerial||!strings.HasPrefix(strings.ToLower(frozen.FinalPath),strings.ToLower(working.Identity.FinalPath)+"\\"){return ficustody.ErrReclamationProof}
 return nil
}

// Read-only proof adapter, not a wire handler and not a credit capability.
// The eventual authority transaction must additionally measure exact raw
// objects and bind the validated source/observation checkpoint identities.
// Closed receipt compaction is not enabled while this adapter is in use.
func newUSNRetentionCoverage(c StartupConfig,roots []ficustody.BoundedRootWitness,drive string)(usncapture.RetentionCustodyVerifier,error){
 return newUSNRetentionCoverageForPolicy(c,roots,drive,false)
}
func newUSNRetentionCoverageForPolicy(c StartupConfig,roots []ficustody.BoundedRootWitness,drive string,sourceOnly bool)(usncapture.RetentionCustodyVerifier,error){
 scopes,err:=usnRetentionCoverageScopesForPolicy(c,roots,drive,sourceOnly)
 if err!=nil{return nil,err}
 return func(ctx context.Context,lane usncapture.RetentionEvidenceLane,members []spool.ReleasedBatch)(usncapture.RetentionCustodyWitness,error){
  var zero usncapture.RetentionCustodyWitness
  s,ok:=scopes[lane]
  if !ok||ctx==nil||len(members)==0{return zero,ficustody.ErrAccountingAccess}
  if err:=s.verifyRetentionRoots();err!=nil{return zero,err}
  covered,err:=transportsender.VerifyPoolCheckpointCoverage(ctx,s.route.Spool,s.route.ClaimRoot,s.pool.Spec.Path,s.source,members)
  if err!=nil{return zero,err}
  if err:=s.verifyRetentionRoots();err!=nil{return zero,err}
  return usncapture.RetentionCustodyWitness{Complete:covered.Complete,ProofSHA256:covered.ProofSHA256},nil
 },nil
}
