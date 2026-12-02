// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
	"errors"
	"strings"
	"testing"
)

func TestIndependentRuntimeDoesNotAdmitPeerLanes(t *testing.T){
	layout,err:=NewIndependentWindowsLayout(`C:\FI\custody`)
	if err!=nil{t.Fatal(err)}
	s:=independentACLFixture()
	for _,id:=range ProducerIDs(){
		for _,sender:=range []bool{false,true}{
			var index uint64
			witness:=func()IndependentObjectWitness{
				index++
				return IndependentObjectWitness{FileIndex:index,VolumeSerial:1,FinalPath:"native",ACLSHA256:strings.Repeat("a",64)}
			}
			checks:=independentRuntimeChecks{
				identity:func(_ IndependentWriterSIDs,p ProducerID,isSender bool)error{
					if isSender!=sender||(isSender&&p!="")||(!isSender&&p!=id){t.Fatal("incorrect token scope")}
					return nil
				},
				parent:func(_ IndependentLayout,_ IndependentWriterSIDs,p ProducerID,r IndependentParentRole)(IndependentObjectWitness,error){
					if p!=""&&p!=id{t.Fatal("peer parent consulted")}
					if !sender&&(r==ACLSenderParent||r==ACLSenderState||r==ACLSenderStageParent){t.Fatal("producer checked sender namespace")}
					return witness(),nil
				},
				leaf:func(_ IndependentLayout,_ IndependentWriterSIDs,p ProducerID,r IndependentACLRole)(IndependentObjectWitness,error){
					if p!=id{t.Fatal("peer leaf consulted")}
					if r==ACLProducerCapture&&(sender||id!=USNProducer){t.Fatal("unowned native capture consulted")}
					if sender&&(r==ACLProducerState||r==ACLProducerWork){t.Fatal("sender consulted private state")}
					return witness(),nil
				},
			}
			if _,err:=admitIndependentRuntimeLane(layout,s,IndependentRuntimeRole{Producer:id,Sender:sender},checks);err!=nil{t.Fatal(err)}
			checks.identity=func(IndependentWriterSIDs,ProducerID,bool)error{return errors.New("wrong primary token")}
			if _,err:=admitIndependentRuntimeLane(layout,s,IndependentRuntimeRole{Producer:id,Sender:sender},checks);err==nil{t.Fatal("wrong token admitted")}
		}
	}
}
