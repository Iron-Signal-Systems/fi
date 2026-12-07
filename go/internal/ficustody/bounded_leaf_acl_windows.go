// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
 "fmt"
 "golang.org/x/sys/windows"
)

// BoundedLeafACL adds only the authority's retirement capability within
// sender-private frozen descendants. A moved source artifact may keep
// its producer ACL, so DELETE_CHILD is needed on descendant directories.
// The frozen root itself is not deletable by this grant. No producer
// state, capture, spool or checkpoint ACL changes.
func BoundedLeafACL(s IndependentWriterSIDs,id ProducerID,role IndependentACLRole)(CustodyACLWitness,error){
 w,err:=IndependentLeafACL(s,id,role)
 if err!=nil{return w,err}
 if id==SecurityProducer&&role==ACLProducerCapture{
  w.Entries=append(w.Entries,CustodyACLEntry{Type:windows.ACCESS_ALLOWED_ACE_TYPE,Mask:0x00000040,SID:StorageAuthorityServiceSID})
  return w,nil
 }
 if (id==ServerProducer||id==GovernedProducer||id==SecurityProducer)&&role==ACLProducerState&&s.Security!=""{
  // The authority can remove verified completed task files, not write
  // producer checkpoints. Object-only inheritance excludes directories.
  w.Entries=append(w.Entries,CustodyACLEntry{Type:windows.ACCESS_ALLOWED_ACE_TYPE,Flags:windows.OBJECT_INHERIT_ACE|windows.INHERIT_ONLY_ACE,Mask:0x00010000,SID:StorageAuthorityServiceSID})
  return w,nil
 }
 if id==SecurityProducer&&role==ACLProducerRelease{
  w.Entries=append(w.Entries,CustodyACLEntry{Type:windows.ACCESS_ALLOWED_ACE_TYPE,Flags:windows.OBJECT_INHERIT_ACE|windows.INHERIT_ONLY_ACE,Mask:0x00010000,SID:StorageAuthorityServiceSID})
  return w,nil
 }
 if id==SecurityProducer&&role==ACLPublicationLock{
  w.Entries=append(w.Entries,CustodyACLEntry{Type:windows.ACCESS_ALLOWED_ACE_TYPE,Mask:producerLockMask,SID:StorageAuthorityServiceSID})
  return w,nil
 }
 if role!=ACLSenderFrozen{return w,nil}
 if s.Security==""{return CustodyACLWitness{},ErrAccountingAccess}
 w.Entries=append(w.Entries,
  CustodyACLEntry{Type:windows.ACCESS_ALLOWED_ACE_TYPE,Flags:producerInheritFlags|windows.INHERIT_ONLY_ACE,Mask:0x00010000,SID:StorageAuthorityServiceSID},
  CustodyACLEntry{Type:windows.ACCESS_ALLOWED_ACE_TYPE,Flags:windows.CONTAINER_INHERIT_ACE|windows.INHERIT_ONLY_ACE,Mask:0x00000040,SID:StorageAuthorityServiceSID},
 )
 return w,nil
}
func BoundedLeafSDDL(s IndependentWriterSIDs,id ProducerID,role IndependentACLRole)(string,error){
 base,err:=IndependentLeafSDDL(s,id,role)
 if err!=nil{return base,err}
 if id==SecurityProducer&&role==ACLProducerCapture{return base+fmt.Sprintf("(A;;0x00000040;;;%s)",StorageAuthorityServiceSID),nil}
 if (id==ServerProducer||id==GovernedProducer||id==SecurityProducer)&&role==ACLProducerState&&s.Security!=""{return base+fmt.Sprintf("(A;OIIO;0x00010000;;;%s)",StorageAuthorityServiceSID),nil}
 if id==SecurityProducer&&role==ACLProducerRelease{return base+fmt.Sprintf("(A;OIIO;0x00010000;;;%s)",StorageAuthorityServiceSID),nil}
 if id==SecurityProducer&&role==ACLPublicationLock{return base+fmt.Sprintf("(A;;0x%08X;;;%s)",producerLockMask,StorageAuthorityServiceSID),nil}
 if role!=ACLSenderFrozen{return base,nil}
 if _,err:=BoundedLeafACL(s,id,role);err!=nil{return "",err}
 return base+fmt.Sprintf("(A;OICIIO;0x00010000;;;%s)(A;CIIO;0x00000040;;;%s)",StorageAuthorityServiceSID,StorageAuthorityServiceSID),nil
}
func ValidateBoundedLeafACL(actual CustodyACLWitness,s IndependentWriterSIDs,id ProducerID,role IndependentACLRole)error{
 if id==SecurityProducer&&role==ACLProducerCapture{want,err:=BoundedLeafACL(s,id,role);if err!=nil{return err};return exactRetirementACL(actual,want)}
 if (id==ServerProducer||id==GovernedProducer||id==SecurityProducer)&&role==ACLProducerState&&s.Security!=""{want,err:=BoundedLeafACL(s,id,role);if err!=nil{return err};return exactRetirementACL(actual,want)}
 if id==SecurityProducer&&(role==ACLProducerRelease||role==ACLPublicationLock){want,err:=BoundedLeafACL(s,id,role);if err!=nil{return err};return exactRetirementACL(actual,want)}
 if role!=ACLSenderFrozen{return ValidateIndependentLeafACL(actual,s,id,role)}
 want,err:=BoundedLeafACL(s,id,role)
 if err!=nil{return err}
 if !actual.Protected||actual.OwnerSID!=want.OwnerSID||len(actual.Entries)!=len(want.Entries){return ErrAccountingAccess}
 expected:=map[CustodyACLEntry]bool{}
 for _,a:=range want.Entries{expected[a]=true}
 for _,a:=range actual.Entries{
  if !expected[a]{return fmt.Errorf("FI bounded frozen ACL unreviewed ACE for %s",a.SID)}
  delete(expected,a)
 }
 if len(expected)!=0{return ErrAccountingAccess}
 return nil
}
func InspectBoundedLeaf(l IndependentLayout,s IndependentWriterSIDs,id ProducerID,role IndependentACLRole)(IndependentObjectWitness,error){
 if id==SecurityProducer&&role==ACLProducerCapture{
  p,err:=l.Producer(id);if err!=nil{return IndependentObjectWitness{},err}
  w,acl,err:=inspectIndependentPath(l.Root(),p.Capture,true);if err!=nil{return w,err}
  return w,ValidateBoundedLeafACL(acl,s,id,role)
 }
 if (id==ServerProducer||id==GovernedProducer||id==SecurityProducer)&&role==ACLProducerState&&s.Security!=""{
  p,err:=l.Producer(id);if err!=nil{return IndependentObjectWitness{},err}
  w,acl,err:=inspectIndependentPath(l.Root(),p.State,true);if err!=nil{return w,err}
  return w,ValidateBoundedLeafACL(acl,s,id,role)
 }
 if id==SecurityProducer&&(role==ACLProducerRelease||role==ACLPublicationLock){
  p,err:=l.Producer(id);if err!=nil{return IndependentObjectWitness{},err}
  path,isDir:=p.Release,true
  if role==ACLPublicationLock{path,isDir=p.PublicationLock,false}
  w,acl,err:=inspectIndependentPath(l.Root(),path,isDir);if err!=nil{return w,err}
  return w,ValidateBoundedLeafACL(acl,s,id,role)
 }
 if role!=ACLSenderFrozen{return InspectIndependentLeaf(l,s,id,role)}
 if err:=s.validateForLayout(l);err!=nil{return IndependentObjectWitness{},err}
 p,err:=l.Producer(id)
 if err!=nil{return IndependentObjectWitness{},err}
 w,acl,err:=inspectIndependentPath(l.Root(),p.FrozenRaw,true)
 if err!=nil{return IndependentObjectWitness{},err}
 if err:=ValidateBoundedLeafACL(acl,s,id,role);err!=nil{return IndependentObjectWitness{},err}
 return w,nil
}
