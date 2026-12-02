// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestIndependentParentACLBoundaries(t *testing.T){
	s:=independentACLFixture()
	for _,role:=range []IndependentParentRole{ACLAnchorParent,ACLProducerParent,ACLSenderParent,ACLSenderStageParent,ACLSenderState}{
		id:=ProducerID("")
		if role==ACLProducerParent{id=GovernedProducer}
		w,err:=IndependentParentACL(s,id,role)
		if err!=nil{t.Fatal(err)}
		if err:=ValidateIndependentParentACL(w,s,id,role);err!=nil{t.Fatal(err)}
		sddl,err:=IndependentParentSDDL(s,id,role)
		if err!=nil{t.Fatal(err)}
		if _,err:=windows.SecurityDescriptorFromString(sddl);err!=nil{t.Fatal(err)}
		for _,ace:=range w.Entries{
			if role!=ACLSenderState&&ace.Flags!=0{t.Fatal("parent grants inheritable permissions")}
			if ace.Mask&custodyMutationMask!=0&&(role!=ACLSenderState||ace.SID!=s.Sender){t.Fatal("unexpected parent mutation authority")}
			if role==ACLProducerParent&&ace.SID==s.Server{t.Fatal("peer collector admitted")}
		}
		w.Entries[0].Mask|=uint32(0x00000040) // FILE_DELETE_CHILD
		if err:=ValidateIndependentParentACL(w,s,id,role);err==nil{t.Fatal("parent deletion authority accepted")}
	}
	if _,err:=IndependentParentACL(s,ServerProducer,ACLAnchorParent);err==nil{t.Fatal("producer accepted for common parent")}
	if _,err:=IndependentParentACL(s,"",ACLProducerParent);err==nil{t.Fatal("missing producer accepted")}
	if err:=VerifyIndependentWriterIdentity(s,ServerProducer,true);err==nil{t.Fatal("ambiguous sender identity accepted")}
}

func TestIndependentParentPaths(t *testing.T){
	l,err:=NewIndependentWindowsLayout(`C:\FI\custody`)
	if err!=nil{t.Fatal(err)}
	for _,role:=range []IndependentParentRole{ACLAnchorParent,ACLSenderParent,ACLSenderStageParent,ACLSenderState}{
		p,err:=independentParentPath(l,"",role)
		if err!=nil||p==""{t.Fatalf("missing parent %s: %v",role,err)}
	}
	for _,id:=range ProducerIDs(){
		p,err:=independentParentPath(l,id,ACLProducerParent)
		want,_:=l.Producer(id)
		if err!=nil||p!=want.Root{t.Fatal("wrong producer parent")}
	}
}

func TestGovernedObservationSourceParentDoesNotInherit(t *testing.T){
 s:=independentACLFixture()
 w,err:=IndependentParentACL(s,USNProducer,ACLProducerParent)
 if err!=nil{t.Fatal(err)}
 found:=false
 for _,a:=range w.Entries{
  if a.SID==s.Governed{
   found=true
   if a.Flags!=0||a.Mask!=producerReadMask||a.Mask&custodyMutationMask!=0{t.Fatal("governed reader gained inheritable or mutable parent access")}
  }
 }
 if !found{t.Fatal("missing read-only governed traversal")}
}
