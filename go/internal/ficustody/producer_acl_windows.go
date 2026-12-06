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

// IndependentWriterSIDs binds the non-admin runtime accounts to their
// actual native primary SIDs. Shared accounts cannot satisfy this contract.
// Privileged raw journal and object helpers are not custody writers.
type IndependentWriterSIDs struct {
 Server, Governed, USN, Sender string
 Security string // Required for bounded custody.
 GovernedObservation string // Dedicated fifth producer account.
}

func (s IndependentWriterSIDs) validate()error{
 seen:=map[string]bool{localAdminSID:true,localSystemSID:true,rotatingOwnerRightsSID:true}
 writers:=[]string{s.Server,s.Governed,s.USN,s.Sender}
 if s.Security!=""{writers=append(writers,s.Security)}
 if s.GovernedObservation!=""{
  if s.Security==""{return errors.New("FI observation identity requires bounded Security identity")}
  writers=append(writers,s.GovernedObservation)
 }
 for _,v:=range writers{
  sid,err:=windows.StringToSid(v)
  // Per-host domain gMSAs have domain account SIDs, not well-known
  // aliases, builtin groups, service SID aliases or local system accounts.
  if err!=nil||sid==nil||sid.String()!=v||!strings.HasPrefix(v,"S-1-5-21-")||seen[v]{
   return errors.New("FI independent custody requires distinct canonical domain account SIDs")
  }
  seen[v]=true
 }
 return nil
}

func (s IndependentWriterSIDs) validateForLayout(l IndependentLayout)error{
 if err:=s.validate();err!=nil{return err}
 if l.FiveProducers()!=(s.GovernedObservation!=""){return errors.New("FI custody layout and governed observation identity must match")}
 if l.FourProducers()!=(s.Security!=""){
  return errors.New("FI custody layout and Security writer identity must select the same producer inventory")
 }
 return nil
}

func (s IndependentWriterSIDs) forProducer(id ProducerID)(string,error){
 if err:=s.validate();err!=nil{return "",err}
 switch id{
 case ServerProducer:return s.Server,nil
 case GovernedProducer:return s.Governed,nil
 case GovernedObservationProducer:
  if s.GovernedObservation!=""{return s.GovernedObservation,nil}
  return "",errors.New("FI governed observation writer SID missing")
 case USNProducer:return s.USN,nil
 case SecurityProducer:
  if s.Security!=""{return s.Security,nil}
  return "",errors.New("FI independent Security writer SID missing")
 default:return "",fmt.Errorf("unknown FI producer %q",id)
 }
}

// During staged development the old inventory is still separately
// admitted. On the five-producer inventory ONLY the observation account
// reads source capture; the governed baseline has no such access.
func(s IndependentWriterSIDs) observationReader()string{
 if s.GovernedObservation!=""{return s.GovernedObservation}
 return s.Governed
}

type IndependentACLRole string
const (
 ACLProducerState IndependentACLRole = "producer-state"
 ACLProducerWork IndependentACLRole = "producer-work"
 ACLProducerSpool IndependentACLRole = "producer-spool"
 ACLProducerRelease IndependentACLRole = "producer-release"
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
  if id!=USNProducer&&id!=SecurityProducer{return CustodyACLWitness{},errors.New("producer has no original capture custody")}
  add(writer,producerModifyMask)
  // Only the governed observation reader may inspect retained USN
  // source bytes. No governed, collector or sender ACE is added to
  // Security raw capture; the USN exclusion metadata contract remains.
  if id==USNProducer{add(s.observationReader(),producerReadMask)}
 case ACLProducerRelease:
  add(writer,producerModifyMask)
  add(s.Sender,producerReadMask)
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
 // The sender needs to traverse/stat the state directory to open the
 // shared publication lock. This ACE does NOT inherit into private
 // checkpoint or runtime journal files and grants no listing or write.
 if role==ACLProducerState{
  w.Entries=append(w.Entries,CustodyACLEntry{
   Type:windows.ACCESS_ALLOWED_ACE_TYPE,Flags:0,
   Mask:0x001000A0,SID:s.Sender,
  })
 }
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
  if ace.Flags==producerInheritFlags{flags="OICI"}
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

