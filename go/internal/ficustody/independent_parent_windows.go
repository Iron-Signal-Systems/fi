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

// IndependentParentRole is an exact closed set of enclosing namespace objects.
// Parent permissions never inherit into a peer's leaf and do not grant
// directory creation, deletion, ACL changes, or ownership changes.
type IndependentParentRole string

const (
	ACLAnchorParent IndependentParentRole = "anchor"
	ACLProducerParent IndependentParentRole = "producer-parent"
	ACLSenderParent IndependentParentRole = "sender-parent"
	ACLSenderStageParent IndependentParentRole = "sender-stage-parent"
	ACLSenderState IndependentParentRole = "sender-state"
)

func independentParentPath(l IndependentLayout, id ProducerID, role IndependentParentRole) (string,error) {
	if l.Root()=="" { return "",errors.New("FI independent anchor absent") }
	switch role {
	case ACLAnchorParent:
		if id=="" { return l.Root(),nil }
	case ACLProducerParent:
		p,err:=l.Producer(id)
		return p.Root,err
	case ACLSenderParent:
		if id=="" { return l.Root()+`\sender`,nil }
	case ACLSenderStageParent:
		if id=="" { return l.Root()+`\sender\stage`,nil }
	case ACLSenderState:
		if id=="" { return l.SenderState(),nil }
	}
	return "",fmt.Errorf("invalid FI parent role %s/%s",id,role)
}

func IndependentParentACL(s IndependentWriterSIDs,id ProducerID,role IndependentParentRole)(CustodyACLWitness,error){
	if err:=s.validate();err!=nil{return CustodyACLWitness{},err}
	w:=CustodyACLWitness{OwnerSID:localAdminSID,Protected:true}
	flags:=uint8(0)
	if role==ACLSenderState{flags=producerInheritFlags}
	add:=func(sid string,mask uint32){
		for i:=range w.Entries{
			if w.Entries[i].SID==sid{w.Entries[i].Mask|=mask;return}
		}
		w.Entries=append(w.Entries,CustodyACLEntry{Type:windows.ACCESS_ALLOWED_ACE_TYPE,Flags:flags,Mask:mask,SID:sid})
	}
	add(localAdminSID,producerReadMask)
	add(localSystemSID,producerReadMask)
	switch role{
	case ACLAnchorParent:
		if id!=""{return CustodyACLWitness{},errors.New("anchor role does not accept producer ID")}
		for _,sid:=range []string{s.Server,s.Governed,s.USN,s.Sender}{add(sid,producerReadMask)}
		if s.Security!=""{add(s.Security,producerReadMask)}
		if s.GovernedObservation!=""{add(s.GovernedObservation,producerReadMask)}
	case ACLProducerParent:
		writer,err:=s.forProducer(id)
		if err!=nil{return CustodyACLWitness{},err}
		add(writer,producerReadMask)
		add(s.USN,producerReadMask)
		add(s.Sender,producerReadMask)
		if id==USNProducer{
			// Non-inheriting access to reach the original capture leaf.
			add(s.observationReader(),producerReadMask)
		}
	case ACLSenderParent,ACLSenderStageParent:
		if id!=""{return CustodyACLWitness{},errors.New("sender parent does not accept producer ID")}
		add(s.Sender,producerReadMask)
		add(s.USN,producerReadMask)
	case ACLSenderState:
		if id!=""{return CustodyACLWitness{},errors.New("sender state does not accept producer ID")}
		add(s.Sender,producerModifyMask)
		add(s.USN,producerReadMask)
		add(rotatingOwnerRightsSID,producerOwnerRightsMask)
	default:return CustodyACLWitness{},fmt.Errorf("unknown FI parent role %q",role)
	}
	return w,nil
}

func IndependentParentSDDL(s IndependentWriterSIDs,id ProducerID,role IndependentParentRole)(string,error){
	w,err:=IndependentParentACL(s,id,role)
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

func ValidateIndependentParentACL(actual CustodyACLWitness,s IndependentWriterSIDs,id ProducerID,role IndependentParentRole)error{
	expected,err:=IndependentParentACL(s,id,role)
	if err!=nil{return err}
	if !actual.Protected||actual.OwnerSID!=expected.OwnerSID||len(actual.Entries)!=len(expected.Entries){
		return errors.New("FI independent parent requires exact protected owner and ACL")
	}
	want:=map[string]CustodyACLEntry{}
	for _,ace:=range expected.Entries{want[ace.SID]=ace}
	for _,ace:=range actual.Entries{
		v,ok:=want[ace.SID]
		if !ok||ace!=v{return fmt.Errorf("FI independent parent unreviewed ACE for %q",ace.SID)}
		delete(want,ace.SID)
	}
	if len(want)!=0{return errors.New("FI independent parent missing required ACE")}
	return nil
}

// InspectIndependentParent reads the anchor itself or an exact descendant
// through native non-reparse handles. It never mutates the installed DACL.
func InspectIndependentParent(l IndependentLayout,s IndependentWriterSIDs,id ProducerID,role IndependentParentRole)(IndependentObjectWitness,error){
	if err:=s.validateForLayout(l);err!=nil{return IndependentObjectWitness{},err}
	path,err:=independentParentPath(l,id,role)
	if err!=nil{return IndependentObjectWitness{},err}
	var w IndependentObjectWitness
	var acl CustodyACLWitness
	if role==ACLAnchorParent{
		h,anchor,err:=openIndependentObject(path,true,true)
		if err!=nil{return w,err}
		defer windows.CloseHandle(h)
		sd,err:=windows.GetSecurityInfo(h,windows.SE_FILE_OBJECT,windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err!=nil{return w,err}
		acl,anchor.ACLSHA256,err=decodeCustodyACLWitness(sd)
		if err!=nil{return w,err}
		w=anchor
	}else{
		w,acl,err=inspectIndependentPath(l.Root(),path,true)
		if err!=nil{return w,err}
	}
	if err:=ValidateIndependentParentACL(acl,s,id,role);err!=nil{return IndependentObjectWitness{},err}
	return w,nil
}

// VerifyIndependentWriterIdentity compares the actual process token rather
// than trusting the configured SCM account name.
func VerifyIndependentWriterIdentity(s IndependentWriterSIDs,id ProducerID,sender bool)error{
	if err:=s.validate();err!=nil{return err}
	var want string
	if sender{
		if id!=""{return errors.New("sender identity cannot be a producer")}
		want=s.Sender
	}else{
		var err error
		want,err=s.forProducer(id)
		if err!=nil{return err}
	}
	got,err:=CurrentWriterTokenSID()
	if err!=nil{return err}
	if got!=want{return errors.New("FI independent runtime primary token does not match admitted writer")}
	return nil
}
