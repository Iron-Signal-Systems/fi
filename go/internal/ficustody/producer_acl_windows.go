// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
 "errors"
 "fmt"
 "strings"

 "golang.org/x/sys/windows"
)

// IndependentWriterSIDs binds the four non-admin runtime accounts to their
// actual native primary SIDs. Shared accounts cannot satisfy this contract.
// Privileged raw journal and object helpers are not custody writers.
type IndependentWriterSIDs struct {
 Server, Governed, USN, Sender string
}

func (s IndependentWriterSIDs) validate()error{
 seen:=map[string]bool{localAdminSID:true,localSystemSID:true,rotatingOwnerRightsSID:true}
 for _,v:=range []string{s.Server,s.Governed,s.USN,s.Sender}{
  sid,err:=windows.StringToSid(v)
  // Per-host domain gMSAs have domain account SIDs, not well-known
  // aliases, builtin groups, service SID aliases or local system accounts.
  if err!=nil||sid==nil||sid.String()!=v||!strings.HasPrefix(v,"S-1-5-21-")||seen[v]{
   return errors.New("FI independent custody requires four distinct canonical domain account SIDs")
  }
  seen[v]=true
 }
 return nil
}

func (s IndependentWriterSIDs) forProducer(id ProducerID)(string,error){
 if err:=s.validate();err!=nil{return "",err}
 switch id{
 case ServerProducer:return s.Server,nil
 case GovernedProducer:return s.Governed,nil
 case USNProducer:return s.USN,nil
 default:return "",fmt.Errorf("unknown FI producer %q",id)
 }
}

type IndependentACLRole string
const (
 ACLProducerState IndependentACLRole = "producer-state"
 ACLProducerWork IndependentACLRole = "producer-work"
 ACLProducerSpool IndependentACLRole = "producer-spool"
 ACLProducerCapture IndependentACLRole = "producer-capture"
 ACLSenderFrozen IndependentACLRole = "sender-frozen"
 ACLSenderStage IndependentACLRole = "sender-stage"
 ACLPublicationLock IndependentACLRole = "publication-lock"
)

// Exact protected leaf contracts, not a permission to rotate a directory
// or exclude USN records. Parent/traversal, native identity and replacement
// spool security are separate installation gates.
const (
 producerReadMask uint32 = 0x001200A9
 producerModifyMask uint32 = 0x001301BF
 producerLockMask uint32 = 0x0012019F // read/write, synchronize; no DELETE
 producerOwnerRightsMask uint32 = 0x00020000 // suppress implicit WRITE_DAC
 producerInheritFlags uint8 = windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE
)

func IndependentLeafACL(s IndependentWriterSIDs,id ProducerID,role IndependentACLRole)(CustodyACLWitness,error){
 writer,err:=s.forProducer(id)
 if err!=nil{return CustodyACLWitness{},err}
 w:=CustodyACLWitness{OwnerSID:localAdminSID,Protected:true}
 flags:=producerInheritFlags
 if role==ACLPublicationLock{flags=0}
 add:=func(sid string,mask uint32){
  for i:=range w.Entries{
   if w.Entries[i].SID==sid{w.Entries[i].Mask|=mask;return}
  }
  w.Entries=append(w.Entries,CustodyACLEntry{
   Type:windows.ACCESS_ALLOWED_ACE_TYPE,Flags:flags,Mask:mask,SID:sid})
 }
 add(localAdminSID,producerReadMask)
 add(localSystemSID,producerReadMask)
 switch role{
 case ACLProducerState,ACLProducerWork:
  add(writer,producerModifyMask)
 case ACLProducerCapture:
  if id!=USNProducer{return CustodyACLWitness{},errors.New("only USN owns original capture custody")}
  add(writer,producerModifyMask)
 case ACLProducerSpool:
  add(writer,producerModifyMask)
  add(s.Sender,producerModifyMask)
 case ACLSenderFrozen,ACLSenderStage:
  add(s.Sender,producerModifyMask)
 case ACLPublicationLock:
  add(writer,producerLockMask)
  add(s.Sender,producerLockMask)
 default:return CustodyACLWitness{},fmt.Errorf("unreviewed independent ACL role %q",role)
 }
 // USN must read custody directory/object metadata to establish its native
 // exclusion witness; never grant it peer mutation. The installer must
 // independently verify the enclosing parents and deny namespace aliases.
 add(s.USN,producerReadMask)
 // Owner Rights limits inherited owner privileges on newly created children.
 // Explicit account rights above remain effective.
 add(rotatingOwnerRightsSID,producerOwnerRightsMask)
 return w,nil
}

// IndependentLeafSDDL is the single deterministic installer/readback contract.
// It grants no WRITE_DAC or WRITE_OWNER to service identities.
func IndependentLeafSDDL(s IndependentWriterSIDs,id ProducerID,role IndependentACLRole)(string,error){
 w,err:=IndependentLeafACL(s,id,role)
 if err!=nil{return "",err}
 var out strings.Builder
 out.WriteString("O:BAD:P")
 for _,ace:=range w.Entries{
  flags:=""
  if ace.Flags!=0{flags="OICI"}
  fmt.Fprintf(&out,"(A;%s;0x%08X;;;%s)",flags,ace.Mask,ace.SID)
 }
 return out.String(),nil
}

// ValidateIndependentLeafACL rejects any difference in exact protected
// initial DACL, including cross-producer rights and owner-admin authority.
func ValidateIndependentLeafACL(actual CustodyACLWitness,s IndependentWriterSIDs,id ProducerID,role IndependentACLRole)error{
 expected,err:=IndependentLeafACL(s,id,role)
 if err!=nil{return err}
 if !actual.Protected||actual.OwnerSID!=expected.OwnerSID||len(actual.Entries)!=len(expected.Entries){
  return errors.New("FI independent custody requires exact protected leaf owner and ACL")
 }
 want:=map[string]CustodyACLEntry{}
 for _,ace:=range expected.Entries{want[ace.SID]=ace}
 for _,ace:=range actual.Entries{
  v,ok:=want[ace.SID]
  if !ok||ace!=v{return fmt.Errorf("FI independent custody unreviewed or changed ACE for %q",ace.SID)}
  delete(want,ace.SID)
 }
 if len(want)!=0{return errors.New("FI independent custody required ACE missing")}
 return nil
}

// InspectIndependentLeafDirectoryACL uses kernel readback, not an installer
// plan or a string comparison of a requested SDDL. Lock files need separate
// file-handle readback because the existing inspector is directory-only.
func InspectIndependentLeafDirectoryACL(path string,s IndependentWriterSIDs,id ProducerID,role IndependentACLRole)(CustodyACLWitness,string,error){
 if role==ACLPublicationLock{return CustodyACLWitness{},"",errors.New("publication lock requires file-specific native readback")}
 w,digest,err:=inspectCustodyACLWitness(path)
 if err!=nil{return CustodyACLWitness{},"",err}
 if err:=ValidateIndependentLeafACL(w,s,id,role);err!=nil{return CustodyACLWitness{},"",err}
 return w,digest,nil
}
