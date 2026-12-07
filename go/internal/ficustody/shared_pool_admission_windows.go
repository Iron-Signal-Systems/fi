// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
 "path/filepath"
 "strings"

 "golang.org/x/sys/windows"
)

// Only attributes, READ_CONTROL, traverse and synchronize on the pool
// root itself. No listing, write, deletion or inheritance. USN already
// has its original witness access; do not replace or widen that ACE.
const sharedPoolTraversalMask uint32 = 0x001200A0

func SharedPoolACL(s IndependentWriterSIDs)(CustodyACLWitness,error){
 if s.GovernedObservation==""||s.Security==""{return CustodyACLWitness{},ErrAccountingAccess}
 w,err:=BoundedPoolACL(s)
 if err!=nil{return w,err}
 for _,sid:=range []string{s.Server,s.Governed,s.GovernedObservation,s.Security}{
  w.Entries=append(w.Entries,CustodyACLEntry{Type:windows.ACCESS_ALLOWED_ACE_TYPE,Mask:sharedPoolTraversalMask,SID:sid})
 }
 return w,nil
}
func SharedPoolSDDL(s IndependentWriterSIDs)(string,error){
 w,err:=SharedPoolACL(s)
 if err!=nil{return "",err}
 return spilloverSDDL(w),nil
}
func ValidateSharedPoolACL(actual CustodyACLWitness,s IndependentWriterSIDs)error{
 want,err:=SharedPoolACL(s)
 if err!=nil{return err}
 return exactRetirementACL(actual,want)
}

// Generic native root readers are also used by existing sender
// retirement and source verification. Accept only either exact known
// descriptor. Shared-mode installation and inventory independently
// require the new descriptor, never fall back to the old one.
func validateSupportedPoolACL(actual CustodyACLWitness,s IndependentWriterSIDs)error{
 if err:=ValidateBoundedPoolACL(actual,s);err==nil{return nil}
 return ValidateSharedPoolACL(actual,s)
}

func AdmitSharedPoolRoot(spec BoundedRootSpec,s IndependentWriterSIDs,guid string)(BoundedRootWitness,error){
 if spec.Role!=BoundedSenderPool{return BoundedRootWitness{},ErrAccountingAccess}
 w,err:=AdmitBoundedAccountingRoot(spec,s,guid)
 if err!=nil{return BoundedRootWitness{},err}
 now,acl,actual,err:=openBoundedRoot(spec.Path)
 if err!=nil{return BoundedRootWitness{},err}
 if !sameBoundedIdentity(w.Identity,now)||!strings.EqualFold(actual,w.VolumeGUID){return BoundedRootWitness{},ErrReclamationProof}
 if err:=ValidateSharedPoolACL(acl,s);err!=nil{return BoundedRootWitness{},err}
 return w,nil
}

type ProducerSpilloverWitness struct{
 Pool BoundedRootWitness
 Partition IndependentObjectWitness
}

// InspectProducerSpillover is read-only installer/authority verification
// of one exact lane. It is not a token admission or a capacity grant.
func InspectProducerSpillover(p BoundedPlacement,s IndependentWriterSIDs,lane BoundedProducerLane,poolGUID string)(ProducerSpilloverWitness,error){
 var zero ProducerSpilloverWitness
 partitions,err:=PlanSpilloverPartitions(p)
 if err!=nil{return zero,err}
 var path string
 for _,part:=range partitions{if part.Lane==lane{if path!=""{return zero,ErrAccountingAccess};path=part.Path}}
 if path==""{return zero,ErrAccountingAccess}
 pool,err:=AdmitSharedPoolRoot(p.SenderPool,s,poolGUID)
 if err!=nil{return zero,err}
 parentPath:=filepath.Join(p.SenderPool.Path,SpilloverDirectoryName)
 parent,acl,err:=inspectIndependentPath(p.SenderPool.Path,parentPath,true)
 if err!=nil{return zero,err}
 want,err:=SpilloverParentACL(s)
 if err!=nil{return zero,err}
 if err:=exactRetirementACL(acl,want);err!=nil{return zero,err}
 if parent.FileIndex==pool.Identity.FileIndex||!nativePathMatch(parent,pool.Identity,strings.TrimRight(pool.Identity.FinalPath,"\\")+"\\"+SpilloverDirectoryName){return zero,ErrReclamationProof}
 part,acl,err:=inspectIndependentPath(p.SenderPool.Path,path,true)
 if err!=nil{return zero,err}
 want,err=SpilloverPartitionACL(s,lane.Producer.ID)
 if err!=nil{return zero,err}
 if err:=exactRetirementACL(acl,want);err!=nil{return zero,err}
 if part.FileIndex==parent.FileIndex||part.FileIndex==pool.Identity.FileIndex||!nativePathMatch(part,pool.Identity,strings.TrimRight(parent.FinalPath,"\\")+"\\"+filepath.Base(path)){return zero,ErrReclamationProof}
 after,err:=AdmitSharedPoolRoot(p.SenderPool,s,poolGUID)
 if err!=nil{return zero,err}
 if !sameBoundedIdentity(pool.Identity,after.Identity){return zero,ErrReclamationProof}
 afterParent,_,err:=inspectIndependentPath(p.SenderPool.Path,parentPath,true)
 if err!=nil{return zero,err}
 if !sameBoundedIdentity(parent,afterParent){return zero,ErrReclamationProof}
 return ProducerSpilloverWitness{Pool:pool,Partition:part},nil
}

// AdmitProducerSpillover reads only the producer's own installed leaf
// and its parents under the actual primary writer token. A peer path
// or caller-declared account never becomes a runtime capability.
func AdmitProducerSpillover(p BoundedPlacement,s IndependentWriterSIDs,lane BoundedProducerLane,poolGUID string)(ProducerSpilloverWitness,error){
 if err:=VerifyIndependentWriterIdentity(s,lane.Producer.ID,false);err!=nil{return ProducerSpilloverWitness{},err}
 return InspectProducerSpillover(p,s,lane,poolGUID)
}
