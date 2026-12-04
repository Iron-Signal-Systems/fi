// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// ProducerCapacityPolicy describes the total allocation for one producer,
// not an allocation multiplied by the number of captured volumes.
// Native volume free-space policy remains independent of this quota.
type ProducerCapacityPolicy struct {
	RolloverBytes uint64
	WorkingMultiplier uint64
	TransactionHeadroomBytes uint64
	ProcessingHeadroomBytes uint64
}

func (p ProducerCapacityPolicy) Limit() (uint64, error) {
	if p.RolloverBytes == 0 || p.WorkingMultiplier < 3 || p.WorkingMultiplier > 16 ||
		p.RolloverBytes > ^uint64(0)/p.WorkingMultiplier {
		return 0, errors.New("FI producer working allocation invalid or overflows")
	}
	limit := p.RolloverBytes*p.WorkingMultiplier
	if p.TransactionHeadroomBytes == 0 || p.TransactionHeadroomBytes >= limit ||
		p.ProcessingHeadroomBytes >= limit-p.TransactionHeadroomBytes {
		return 0, errors.New("FI producer protected headroom exceeds working allocation")
	}
	if limit-p.TransactionHeadroomBytes-p.ProcessingHeadroomBytes < p.RolloverBytes {
		return 0, errors.New("FI producer ordinary capacity cannot hold one rollover")
	}
	return limit,nil
}

// ProducerCapacityPolicies is a value-only approval contract.
type ProducerCapacityPolicies struct {
	Collector, Governed, USN, Security ProducerCapacityPolicy
}

func (p ProducerCapacityPolicies) For(id ProducerID) (ProducerCapacityPolicy,error) {
	switch id {
	case ServerProducer: return p.Collector,nil
	case GovernedProducer: return p.Governed,nil
	case USNProducer: return p.USN,nil
	case SecurityProducer: return p.Security,nil
	default: return ProducerCapacityPolicy{},errors.New("FI unknown producer capacity owner")
	}
}

func (p ProducerCapacityPolicies) Validate() error {
	for _,id:=range []ProducerID{ServerProducer,GovernedProducer,USNProducer,SecurityProducer} {
		policy,_:=p.For(id)
		if _,err:=policy.Limit();err!=nil{return fmt.Errorf("%s: %w",id,err)}
	}
	return nil
}

// ProducerLaneCapacity is a logical capacity domain. WorkingRoot remains
// the installer-admitted physical witness; it is never a shared quota.
type ProducerLaneCapacity struct {
	Lane BoundedProducerLane
	LimitBytes,TransactionHeadroomBytes,ProcessingHeadroomBytes uint64
}

func ProducerLaneID(lane BoundedProducerLane) (string,error) {
	if len(lane.Drive)!=1 || lane.Drive[0]<'A' || lane.Drive[0]>'Z' ||
		len(lane.WorkingRoot)<3 || lane.WorkingRoot[:1]!=lane.Drive {
		return "",ErrAccountingAccess
	}
	layout,err:=NewFourProducerWindowsLayout(lane.WorkingRoot)
	if err!=nil{return "",err}
	exact,err:=layout.Producer(lane.Producer.ID)
	if err!=nil{return "",err}
	exact.SenderStage=""
	if exact!=lane.Producer{return "",ErrAccountingAccess}
	return lane.Drive+"-"+string(lane.Producer.ID),nil
}

// ProducerAccountingRootID uses an admitted native volume/root identity,
// not a drive alias or a caller-provided arbitrary path.
func ProducerAccountingRootID(nativeRoot string,id ProducerID) (string,error) {
	if _,err:=(ProducerCapacityPolicies{}).For(id);err!=nil{return "",err}
	root:=strings.ToLower(strings.TrimRight(nativeRoot,"\\"))
	if !strings.HasPrefix(root,"\\\\?\\volume{")||!strings.Contains(root,"}\\") {
		return "",ErrAccountingAccess
	}
	result:=root+"\\"+string(id)
	if len(result)>256{return "",ErrAccountingAccess}
	return result,nil
}

func divideCapacity(total uint64,n,i int)uint64 {
	v:=total/uint64(n)
	if uint64(i)<total%uint64(n){v++}
	return v
}

// PlanProducerCapacity partitions each producer's approved total among
// its exact volume lanes, in deterministic drive order. Every producer
// receives its full allocation exactly once, and no lane can consume a
// peer producer's reserved headroom. No native mutations or admission.
func PlanProducerCapacity(p BoundedPlacement, policies ProducerCapacityPolicies)([]ProducerLaneCapacity,error) {
	if err:=policies.Validate();err!=nil{return nil,err}
	seen:=map[string]bool{}
	byProducer:=map[ProducerID][]BoundedProducerLane{}
	for _,lane:=range p.Lanes{
		id,err:=ProducerLaneID(lane)
		if err!=nil||seen[id]{return nil,ErrAccountingAccess}
		seen[id]=true
		byProducer[lane.Producer.ID]=append(byProducer[lane.Producer.ID],lane)
	}
	var out []ProducerLaneCapacity
	for _,id:=range []ProducerID{ServerProducer,GovernedProducer,USNProducer,SecurityProducer}{
		lanes:=byProducer[id]
		if len(lanes)==0||id==SecurityProducer&&(len(lanes)!=1||lanes[0].WorkingRoot!=p.Anchor){return nil,ErrAccountingAccess}
		sort.Slice(lanes,func(i,j int)bool{return lanes[i].Drive<lanes[j].Drive})
		policy,_:=policies.For(id)
		limit,_:=policy.Limit()
		for i,lane:=range lanes{
			n:=len(lanes)
			entry:=ProducerLaneCapacity{Lane:lane,LimitBytes:divideCapacity(limit,n,i),
				TransactionHeadroomBytes:divideCapacity(policy.TransactionHeadroomBytes,n,i),
				ProcessingHeadroomBytes:divideCapacity(policy.ProcessingHeadroomBytes,n,i)}
			if entry.TransactionHeadroomBytes==0||entry.TransactionHeadroomBytes>=entry.LimitBytes||
				entry.ProcessingHeadroomBytes>=entry.LimitBytes-entry.TransactionHeadroomBytes||
				entry.LimitBytes-entry.TransactionHeadroomBytes-entry.ProcessingHeadroomBytes<divideCapacity(policy.RolloverBytes,n,i){
				return nil,fmt.Errorf("FI producer %s has insufficient capacity for %s lane",id,lane.Drive)
			}
			out=append(out,entry)
		}
	}
	return out,nil
}
