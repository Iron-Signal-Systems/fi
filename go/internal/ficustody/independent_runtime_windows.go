// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
	"errors"
	"fmt"
)

// IndependentRuntimeRole identifies a producer process or the single
// sender process's selected lane. A sender lane never admits another lane.
type IndependentRuntimeRole struct {
	Producer ProducerID
	Sender bool
}

type independentRuntimeChecks struct {
	identity func(IndependentWriterSIDs,ProducerID,bool)error
	parent func(IndependentLayout,IndependentWriterSIDs,ProducerID,IndependentParentRole)(IndependentObjectWitness,error)
	leaf func(IndependentLayout,IndependentWriterSIDs,ProducerID,IndependentACLRole)(IndependentObjectWitness,error)
}

// AdmitIndependentRuntimeLane proves current primary token and native
// custody for one selected lane only. The returned anchor witness must
// additionally be compared with the installed durable native seed by
// the USN engine; this function does not authorize source suppression.
func AdmitIndependentRuntimeLane(l IndependentLayout,s IndependentWriterSIDs,role IndependentRuntimeRole)(IndependentObjectWitness,error){
	return admitIndependentRuntimeLane(l,s,role,independentRuntimeChecks{
		identity:VerifyIndependentWriterIdentity,parent:InspectIndependentParent,leaf:InspectIndependentLeaf,
	})
}

func admitIndependentRuntimeLane(l IndependentLayout,s IndependentWriterSIDs,role IndependentRuntimeRole,c independentRuntimeChecks)(IndependentObjectWitness,error){
	if err:=s.validateForLayout(l);err!=nil{return IndependentObjectWitness{},err}
	if _,err:=l.Producer(role.Producer);err!=nil{return IndependentObjectWitness{},err}
	if c.identity==nil||c.parent==nil||c.leaf==nil{return IndependentObjectWitness{},errors.New("FI runtime native checks absent")}
	tokenRole:=role.Producer
	if role.Sender{tokenRole=""}
	if err:=c.identity(s,tokenRole,role.Sender);err!=nil{return IndependentObjectWitness{},err}
	anchor,err:=c.parent(l,s,"",ACLAnchorParent)
	if err!=nil{return IndependentObjectWitness{},fmt.Errorf("FI native anchor: %w",err)}
	if anchor.FileIndex==0||anchor.FinalPath==""||len(anchor.ACLSHA256)!=64{
		return IndependentObjectWitness{},errors.New("FI native anchor witness incomplete")
	}
	seen:=map[uint64]bool{anchor.FileIndex:true}
	accept:=func(w IndependentObjectWitness,err error)error{
		if err!=nil{return err}
		if w.FileIndex==0||seen[w.FileIndex]||w.VolumeSerial!=anchor.VolumeSerial||w.FinalPath==""||len(w.ACLSHA256)!=64{
			return errors.New("FI runtime native custody alias or incomplete witness")
		}
		seen[w.FileIndex]=true
		return nil
	}
	if err:=accept(c.parent(l,s,role.Producer,ACLProducerParent));err!=nil{return IndependentObjectWitness{},err}
	var leaves []IndependentACLRole
	if role.Sender{
		for _,p:=range []IndependentParentRole{ACLSenderParent,ACLSenderStageParent,ACLSenderState}{
			if err:=accept(c.parent(l,s,"",p));err!=nil{return IndependentObjectWitness{},err}
		}
		leaves=[]IndependentACLRole{ACLProducerSpool,ACLProducerRelease,ACLPublicationLock,ACLSenderStage,ACLSenderFrozen}
	}else{
		leaves=[]IndependentACLRole{ACLProducerState,ACLProducerWork,ACLProducerSpool,ACLProducerRelease,ACLPublicationLock}
		if role.Producer==USNProducer||role.Producer==SecurityProducer{leaves=append(leaves,ACLProducerCapture)}
	}
	for _,leaf:=range leaves{
		if err:=accept(c.leaf(l,s,role.Producer,leaf));err!=nil{
			return IndependentObjectWitness{},fmt.Errorf("FI native lane %s/%s: %w",role.Producer,leaf,err)
		}
	}
	return anchor,nil
}
