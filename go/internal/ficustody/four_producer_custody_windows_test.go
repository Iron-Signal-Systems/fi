// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package ficustody

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestFourProducerCustodyInventoryAndPrivateSecurityCapture(t *testing.T){
	legacy,err:=NewIndependentWindowsLayout(`C:\FI\custody`)
	if err!=nil{t.Fatal(err)}
	l,err:=NewFourProducerWindowsLayout(`C:\FI\custody`)
	if err!=nil{t.Fatal(err)}
	s:=independentACLFixture()
	if _,err:=legacy.Producer(SecurityProducer);err==nil{t.Fatal("legacy layout admitted Security")}
	if _,err:=IndependentInstallPlan(l,s);err==nil{t.Fatal("four-producer layout without Security SID")}
	s.Security="S-1-5-21-111111111-222222222-333333333-1005"
	if _,err:=IndependentInstallPlan(legacy,s);err==nil{t.Fatal("legacy layout accepted extra identity")}
	objects,err:=IndependentInstallPlan(l,s)
	if err!=nil||len(objects)!=38{t.Fatalf("four-producer inventory: %d %v",len(objects),err)}
	seen:=map[string]bool{}
	for _,o:=range objects{
		if _,err:=windows.SecurityDescriptorFromString(o.SDDL);err!=nil{t.Fatal(err)}
		k:=strings.ToLower(o.Path)
		if seen[k]{t.Fatal("aliased custody path")}
		seen[k]=true
	}
	p,err:=l.Producer(SecurityProducer)
	if err!=nil||p.Capture!=l.Root()+`\security\capture`{t.Fatalf("Security capture: %+v %v",p,err)}
	for _,r:=range []IndependentACLRole{ACLProducerState,ACLProducerWork,ACLProducerCapture,ACLProducerRelease,ACLProducerSpool,ACLPublicationLock,ACLSenderFrozen,ACLSenderStage}{
		w,err:=IndependentLeafACL(s,SecurityProducer,r)
		if err!=nil{t.Fatal(err)}
		for _,ace:=range w.Entries{
			if ace.SID==s.Server||ace.SID==s.Governed{t.Fatalf("peer admitted into Security %s",r)}
			if r==ACLProducerCapture&&ace.SID==s.Sender{t.Fatal("sender admitted to raw Security custody")}
			if ace.Mask&custodyMutationMask!=0&&ace.SID!=s.Security&&ace.SID!=s.Sender{t.Fatal("foreign mutation")}
		}
	}
	anchor,err:=IndependentParentACL(s,"",ACLAnchorParent)
	if err!=nil{t.Fatal(err)}
	found:=false
	for _,ace:=range anchor.Entries{
		if ace.SID==s.Security{found=true;if ace.Flags!=0||ace.Mask!=producerReadMask{t.Fatal("Security anchor authority too broad")}}
	}
	if !found{t.Fatal("missing Security anchor traversal")}
	bad:=s;bad.Security=bad.Server
	if _,err:=IndependentInstallPlan(l,bad);err==nil{t.Fatal("shared Security account accepted")}
}

func TestFourProducerSecurityRuntimeDoesNotInspectPeers(t *testing.T){
	l,err:=NewFourProducerWindowsLayout(`C:\FI\custody`)
	if err!=nil{t.Fatal(err)}
	s:=independentACLFixture()
	s.Security="S-1-5-21-111111111-222222222-333333333-1005"
	for _,sender:=range []bool{false,true}{
		index:=uint64(0)
		witness:=func()IndependentObjectWitness{index++;return IndependentObjectWitness{FileIndex:index,VolumeSerial:1,FinalPath:"native",ACLSHA256:strings.Repeat("a",64)}}
		capture:=false
		checks:=independentRuntimeChecks{
			identity:func(_ IndependentWriterSIDs,id ProducerID,isSender bool)error{
				if isSender!=sender||(sender&&id!="")||(!sender&&id!=SecurityProducer){t.Fatal("wrong identity")}
				return nil
			},
			parent:func(_ IndependentLayout,_ IndependentWriterSIDs,id ProducerID,_ IndependentParentRole)(IndependentObjectWitness,error){
				if id!=""&&id!=SecurityProducer{t.Fatal("peer parent inspected")}
				return witness(),nil
			},
			leaf:func(_ IndependentLayout,_ IndependentWriterSIDs,id ProducerID,r IndependentACLRole)(IndependentObjectWitness,error){
				if id!=SecurityProducer{t.Fatal("peer leaf inspected")}
				if r==ACLProducerCapture{capture=true}
				return witness(),nil
			},
		}
		if _,err:=admitIndependentRuntimeLane(l,s,IndependentRuntimeRole{Producer:SecurityProducer,Sender:sender},checks);err!=nil{t.Fatal(err)}
		if capture==sender{t.Fatal("incorrect raw capture admission")}
	}
}
