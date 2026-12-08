// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
 "fmt"
 "strings"
 "path/filepath"

 "golang.org/x/sys/windows"
)

// SpilloverDirectoryName is an authority-installed, protected namespace
// beneath the existing pool. Ordinary delivery remains at the pool root.
const SpilloverDirectoryName = ".fi-spillover"
const ProtectedUSNArchiveDirectoryName = ".fi-archive"

type SpilloverPartition struct {
 Lane BoundedProducerLane
 Path string
}

// PlanSpilloverPartitions uses the complete installed source inventory,
// not caller-provided paths or a new independent producer quota.
func PlanSpilloverPartitions(p BoundedPlacement)([]SpilloverPartition,error){
 if err:=validateBoundedPlacement(p);err!=nil{return nil,err}
 parent:=filepath.Join(p.SenderPool.Path,SpilloverDirectoryName)
 seen:=map[string]bool{}
 out:=make([]SpilloverPartition,0,len(p.Lanes))
 for _,lane:=range p.Lanes{
  id,err:=ProducerLaneID(lane)
  if err!=nil{return nil,err}
  name:=strings.ToLower(id)
  if seen[name]{return nil,ErrAccountingAccess}
  seen[name]=true
  out=append(out,SpilloverPartition{Lane:lane,Path:filepath.Join(parent,name)})
 }
 if len(out)==0{return nil,ErrAccountingAccess}
 return out,nil
}

// The common parent is non-inheriting and read/traverse only. Its exact
// protected DACL prevents the existing sender pool's modify ACE from
// flowing into spillover. No producer may create sibling partitions.
func SpilloverParentACL(s IndependentWriterSIDs)(CustodyACLWitness,error){
 if s.Security==""||s.GovernedObservation==""{return CustodyACLWitness{},ErrAccountingAccess}
 return IndependentParentACL(s,"",ACLAnchorParent)
}

// SpilloverPartitionACL admits only the owning producer to create and
// mutate its children, not to remove or replace the partition itself.
// USN retains the existing peer read-only custody witness capability.
// Only the independent observation owner receives read-only USN archive
// access. Sender release/handoff permissions remain a separate contract.
func SpilloverPartitionACL(s IndependentWriterSIDs,id ProducerID)(CustodyACLWitness,error){
 if s.Security==""||s.GovernedObservation==""{return CustodyACLWitness{},ErrAccountingAccess}
 writer,err:=s.forProducer(id)
 if err!=nil{return CustodyACLWitness{},err}
 w:=CustodyACLWitness{OwnerSID:localAdminSID,Protected:true}
 add:=func(sid string,mask uint32,flags uint8){
  w.Entries=append(w.Entries,CustodyACLEntry{Type:windows.ACCESS_ALLOWED_ACE_TYPE,SID:sid,Mask:mask,Flags:flags})
 }
 add(localAdminSID,producerReadMask,producerInheritFlags)
 add(localSystemSID,producerReadMask,producerInheritFlags)
 if writer!=s.USN{add(s.USN,producerReadMask,producerInheritFlags)}
 // The independent observation owner already reads the original USN
 // capture. Admit the same read-only evidence in the USN spillover
 // partition, but no sender or other producer partition access.
 if id==USNProducer{add(s.GovernedObservation,producerReadMask,producerInheritFlags)}
 // Sender may traverse this partition to the specifically admitted
 // spool and claim leaves; this never inherits into private evidence.
 add(s.Sender,sharedPoolTraversalMask,0)
 add(writer,producerModifyMask &^ uint32(0x00010000),0)
 add(writer,producerModifyMask,producerInheritFlags|windows.INHERIT_ONLY_ACE)
 add(rotatingOwnerRightsSID,producerOwnerRightsMask,producerInheritFlags)
 return w,nil
}

// The protected child lives within the existing USN accounting domain.
// The producer parent has neither DELETE_CHILD nor WRITE_DAC. The
// child grants no producer write, delete or ownership rights. Authority
// files inherit the read-only observer and explicit Owner Rights ACE.
func ProtectedUSNArchiveACL(s IndependentWriterSIDs)(CustodyACLWitness,error){
 if err:=s.validate();err!=nil{return CustodyACLWitness{},err}
 if s.Security==""||s.GovernedObservation==""{return CustodyACLWitness{},ErrAccountingAccess}
 w:=CustodyACLWitness{OwnerSID:localAdminSID,Protected:true}
 add:=func(sid string,mask uint32,flags uint8){
  w.Entries=append(w.Entries,CustodyACLEntry{Type:windows.ACCESS_ALLOWED_ACE_TYPE,SID:sid,Mask:mask,Flags:flags})
 }
 for _,sid:=range []string{localAdminSID,localSystemSID,s.USN,s.GovernedObservation}{add(sid,producerReadMask,producerInheritFlags)}
 add(rotatingOwnerRightsSID,producerOwnerRightsMask,producerInheritFlags)
 // Only the storage authority may create and remove the retained files.
 // It may not remove the preinstalled directory itself.
 add(StorageAuthorityServiceSID,producerModifyMask &^ uint32(0x00010000),0)
 add(StorageAuthorityServiceSID,producerModifyMask,producerInheritFlags|windows.INHERIT_ONLY_ACE)
 return w,nil
}

func spilloverSDDL(w CustodyACLWitness)string{
 var out strings.Builder
 out.WriteString("O:BAD:P")
 for _,ace:=range w.Entries{
  flags:=""
  if ace.Flags&windows.OBJECT_INHERIT_ACE!=0{flags+="OI"}
  if ace.Flags&windows.CONTAINER_INHERIT_ACE!=0{flags+="CI"}
  if ace.Flags&windows.INHERIT_ONLY_ACE!=0{flags+="IO"}
  fmt.Fprintf(&out,"(A;%s;0x%08X;;;%s)",flags,ace.Mask,ace.SID)
 }
 return out.String()
}

// SpilloverInstallPlan is staged separately from BoundedInstallPlan.
// The installer must activate it together with exclusion, recovery,
// authenticated grants and sender release handling, not independently.
func SpilloverInstallPlan(p BoundedPlacement,s IndependentWriterSIDs)([]BoundedInstallObject,error){
 partitions,err:=PlanSpilloverPartitions(p)
 if err!=nil{return nil,err}
 parent,err:=SpilloverParentACL(s)
 if err!=nil{return nil,err}
 out:=[]BoundedInstallObject{{Root:p.SenderPool,Object:IndependentInstallObject{
  Path:filepath.Join(p.SenderPool.Path,SpilloverDirectoryName),Directory:true,SDDL:spilloverSDDL(parent),
 }}}
 for _,partition:=range partitions{
  acl,err:=SpilloverPartitionACL(s,partition.Lane.Producer.ID)
  if err!=nil{return nil,err}
  out=append(out,BoundedInstallObject{Root:p.SenderPool,Object:IndependentInstallObject{
   Path:partition.Path,Directory:true,SDDL:spilloverSDDL(acl),Producer:partition.Lane.Producer.ID,
  }})
  leaves,err:=spilloverSpoolInstallObjects(p,partition,s)
  if err!=nil{return nil,err}
  out=append(out,leaves...)
  if partition.Lane.Producer.ID==USNProducer{
   protected,err:=ProtectedUSNArchiveACL(s)
   if err!=nil{return nil,err}
   out=append(out,BoundedInstallObject{Root:p.SenderPool,Object:IndependentInstallObject{
    Path:filepath.Join(partition.Path,ProtectedUSNArchiveDirectoryName),Directory:true,SDDL:spilloverSDDL(protected),Producer:USNProducer,
   }})
  }
 }
 return out,nil
}


// The same reviewed leaf ACLs used for working spools are used inside
// each pool partition. The release leaf is provisioned for path policy
// admission; existing producer checkpoints continue to release through
// their original working release directory until sender handoff is ready.
func spilloverSpoolInstallObjects(p BoundedPlacement,part SpilloverPartition,s IndependentWriterSIDs)([]BoundedInstallObject,error){
 id:=part.Lane.Producer.ID
 var out []BoundedInstallObject
 for _,leaf:=range []struct{name string;role IndependentACLRole;dir bool}{
  {"state",ACLProducerState,true},
  {".fi-spool-collector-work",ACLProducerWork,true},
  {"spool",ACLProducerSpool,true},
  {"release",ACLProducerRelease,true},
  {"generation-raw",ACLSenderFrozen,true},
  {filepath.Join("state","spool-publish-boundary.lock"),ACLPublicationLock,false},
 }{
  acl,err:=BoundedLeafSDDL(s,id,leaf.role)
  if err!=nil{return nil,err}
  out=append(out,BoundedInstallObject{Root:p.SenderPool,Object:IndependentInstallObject{Path:filepath.Join(part.Path,leaf.name),Directory:leaf.dir,Producer:id,LeafRole:leaf.role,SDDL:acl}})
 }
 return out,nil
}

// InspectSpilloverSpool verifies every required installed leaf before a
// producer binds the alternate writer. No caller-selected directories.
func InspectSpilloverSpool(p BoundedPlacement,s IndependentWriterSIDs,lane BoundedProducerLane,guid string)(string,error){
 w,err:=InspectProducerSpillover(p,s,lane,guid)
 if err!=nil{return "",err}
 parts,err:=PlanSpilloverPartitions(p)
 if err!=nil{return "",err}
 for _,part:=range parts{
  if part.Lane!=lane{continue}
  objects,err:=spilloverSpoolInstallObjects(p,part,s)
  if err!=nil{return "",err}
  seen:=map[uint64]bool{w.Partition.FileIndex:true}
  for _,o:=range objects{
   leaf:=o.Object
   // The sender-private frozen root is separately verified by installer,
   // authority and sender admission. A producer token must not acquire
   // READ_CONTROL there just to start its own publisher.
   if leaf.LeafRole==ACLSenderFrozen{continue}
   got,acl,err:=inspectIndependentPath(p.SenderPool.Path,leaf.Path,leaf.Directory)
   if err!=nil{return "",err}
   if err:=ValidateBoundedLeafACL(acl,s,lane.Producer.ID,leaf.LeafRole);err!=nil{return "",err}
   rel,err:=filepath.Rel(part.Path,leaf.Path)
   if err!=nil||!filepath.IsLocal(rel)||got.FileIndex==0||seen[got.FileIndex]||!nativePathMatch(got,w.Partition,strings.TrimRight(w.Partition.FinalPath,"\\")+"\\"+rel){return "",ErrReclamationProof}
   seen[got.FileIndex]=true
  }
  return filepath.Join(part.Path,"spool"),nil
 }
 return "",ErrAccountingAccess
}

// SenderSpilloverWitness admits only the sender's published payload and
// frozen claim leaves. Producer state, work and protected archive data
// remain private. The exact original release directory was independently
// admitted by the working lane's runtime witness.
type SenderSpilloverWitness struct {
 Partition ProducerSpilloverWitness
 Spool, ClaimRoot, PublicationLock IndependentObjectWitness
 SpoolPath, ClaimPath string
}

func InspectSenderSpillover(p BoundedPlacement,s IndependentWriterSIDs,lane BoundedProducerLane,guid string)(SenderSpilloverWitness,error){
 var zero SenderSpilloverWitness
 w,err:=InspectProducerSpillover(p,s,lane,guid)
 if err!=nil{return zero,err}
 parts,err:=PlanSpilloverPartitions(p)
 if err!=nil{return zero,err}
 for _,part:=range parts{
  if part.Lane!=lane{continue}
  out:=SenderSpilloverWitness{Partition:w,SpoolPath:filepath.Join(part.Path,"spool"),ClaimPath:filepath.Join(part.Path,"generation-raw")}
  seen:=map[uint64]bool{w.Pool.Identity.FileIndex:true,w.Partition.FileIndex:true}
  for _,leaf:=range []struct{path string;role IndependentACLRole;dir bool;target *IndependentObjectWitness}{
   {out.SpoolPath,ACLProducerSpool,true,&out.Spool},
   {out.ClaimPath,ACLSenderFrozen,true,&out.ClaimRoot},
   {filepath.Join(part.Path,"state","spool-publish-boundary.lock"),ACLPublicationLock,false,&out.PublicationLock},
  }{
   got,acl,err:=inspectIndependentPath(p.SenderPool.Path,leaf.path,leaf.dir)
   if err!=nil{return zero,err}
   if err:=ValidateBoundedLeafACL(acl,s,lane.Producer.ID,leaf.role);err!=nil{return zero,err}
   rel,err:=filepath.Rel(part.Path,leaf.path)
   if err!=nil||!filepath.IsLocal(rel)||got.FileIndex==0||seen[got.FileIndex]||
    !nativePathMatch(got,w.Partition,strings.TrimRight(w.Partition.FinalPath,"\\")+"\\"+rel){return zero,ErrReclamationProof}
   seen[got.FileIndex]=true
   *leaf.target=got
  }
  again,err:=InspectProducerSpillover(p,s,lane,guid)
  if err!=nil{return zero,err}
  if again!=w{return zero,ErrReclamationProof}
  return out,nil
 }
 return zero,ErrAccountingAccess
}

func AdmitSenderSpillover(p BoundedPlacement,s IndependentWriterSIDs,lane BoundedProducerLane,guid string)(SenderSpilloverWitness,error){
 if err:=VerifyIndependentWriterIdentity(s,"",true);err!=nil{return SenderSpilloverWitness{},err}
 return InspectSenderSpillover(p,s,lane,guid)
}
