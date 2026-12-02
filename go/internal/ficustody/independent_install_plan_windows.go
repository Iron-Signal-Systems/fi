// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
	"errors"
	"fmt"
	"strings"
)

// IndependentInstallObject is a topologically ordered fresh-install object.
// It is derived solely from the canonical layout and AD-verified writer SIDs.
type IndependentInstallObject struct {
	Path string
	Directory bool
	SDDL string
	Producer ProducerID
	ParentRole IndependentParentRole
	LeafRole IndependentACLRole
}

// IndependentInstallPlan is also the native readback inventory. No
// caller-supplied path or security descriptor is accepted by this planner.
func IndependentInstallPlan(l IndependentLayout,s IndependentWriterSIDs)([]IndependentInstallObject,error){
	if err:=s.validateForLayout(l);err!=nil{return nil,err}
	var objects []IndependentInstallObject
	parent:=func(id ProducerID,role IndependentParentRole)error{
		path,err:=independentParentPath(l,id,role)
		if err!=nil{return err}
		sddl,err:=IndependentParentSDDL(s,id,role)
		if err!=nil{return err}
		objects=append(objects,IndependentInstallObject{Path:path,Directory:true,SDDL:sddl,Producer:id,ParentRole:role})
		return nil
	}
	leaf:=func(p ProducerLayout,role IndependentACLRole)error{
		path,dir,err:=independentLeafPath(p,role)
		if err!=nil{return err}
		sddl,err:=IndependentLeafSDDL(s,p.ID,role)
		if err!=nil{return err}
		objects=append(objects,IndependentInstallObject{Path:path,Directory:dir,SDDL:sddl,Producer:p.ID,LeafRole:role})
		return nil
	}
	for _,role:=range []IndependentParentRole{ACLAnchorParent,ACLSenderParent,ACLSenderState,ACLSenderStageParent}{
		if err:=parent("",role);err!=nil{return nil,err}
	}
	for _,id:=range l.ProducerIDs(){
		p,err:=l.Producer(id)
		if err!=nil{return nil,err}
		if err:=parent(id,ACLProducerParent);err!=nil{return nil,err}
		for _,role:=range []IndependentACLRole{ACLProducerState,ACLProducerWork,ACLProducerSpool,ACLProducerRelease,ACLSenderFrozen,ACLSenderStage,ACLPublicationLock}{
			if err:=leaf(p,role);err!=nil{return nil,err}
		}
		if id==USNProducer||id==SecurityProducer{
			if err:=leaf(p,ACLProducerCapture);err!=nil{return nil,err}
		}
	}
	seen:=map[string]bool{}
	for _,o:=range objects{
		k:=strings.ToLower(o.Path)
		if k==""||seen[k]{return nil,errors.New("duplicate or missing FI install object")}
		seen[k]=true
	}
	return objects,nil
}

// VerifyIndependentInstalledLayout is an installer-side native readback,
// NOT a replacement for the durable USN native seed. All objects must be
// on the anchor's volume, have distinct native FILE_IDs and exact ACLs.
// Requiring all roles here is appropriate before activation; runtime lane
// admission must instead check only the objects belonging to that lane.
func VerifyIndependentInstalledLayout(l IndependentLayout,s IndependentWriterSIDs)([]IndependentObjectWitness,error){
	objects,err:=IndependentInstallPlan(l,s)
	if err!=nil{return nil,err}
	witnesses:=make([]IndependentObjectWitness,0,len(objects))
	seen:=map[uint64]bool{}
	for _,o:=range objects{
		var w IndependentObjectWitness
		if o.ParentRole!=""{
			w,err=InspectIndependentParent(l,s,o.Producer,o.ParentRole)
		}else{
			w,err=InspectIndependentLeaf(l,s,o.Producer,o.LeafRole)
		}
		if err!=nil{return nil,fmt.Errorf("FI installer native readback %s: %w",o.Path,err)}
		if w.FileIndex==0||seen[w.FileIndex]||(len(witnesses)>0&&w.VolumeSerial!=witnesses[0].VolumeSerial){
			return nil,fmt.Errorf("FI installer aliased or cross-volume object %s",o.Path)
		}
		seen[w.FileIndex]=true
		witnesses=append(witnesses,w)
	}
	return witnesses,nil
}
