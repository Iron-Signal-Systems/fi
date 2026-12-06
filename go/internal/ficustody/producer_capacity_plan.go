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
}

func (p ProducerCapacityPolicy) Limit() (uint64, error) {
	if p.RolloverBytes == 0 || p.WorkingMultiplier < 3 || p.WorkingMultiplier > 16 ||
		p.RolloverBytes > ^uint64(0)/p.WorkingMultiplier {
		return 0, errors.New("FI producer working allocation invalid or overflows")
	}
	limit := p.RolloverBytes*p.WorkingMultiplier
	return limit,nil
}

// ProducerCapacityPolicies is a value-only approval contract.
type ProducerCapacityPolicies struct {
	Collector, Governed, USN, Security ProducerCapacityPolicy
	GovernedObservation ProducerCapacityPolicy
}

func (p ProducerCapacityPolicies) For(id ProducerID) (ProducerCapacityPolicy,error) {
	switch id {
	case ServerProducer: return p.Collector,nil
	case GovernedProducer: return p.Governed,nil
	case GovernedObservationProducer: return p.GovernedObservation,nil
	case USNProducer: return p.USN,nil
	case SecurityProducer: return p.Security,nil
	default: return ProducerCapacityPolicy{},errors.New("FI unknown producer capacity owner")
	}
}

func (p ProducerCapacityPolicies) producerIDs() []ProducerID {
 ids:=[]ProducerID{ServerProducer,GovernedProducer,USNProducer,SecurityProducer}
 if p.GovernedObservation!=(ProducerCapacityPolicy{}){ids=append(ids,GovernedObservationProducer)}
 return ids
}
func (p ProducerCapacityPolicies) Validate() error {
 for _,id:=range p.producerIDs() {
		policy,_:=p.For(id)
		if _,err:=policy.Limit();err!=nil{return fmt.Errorf("%s: %w",id,err)}
	}
	return nil
}

// ProducerLaneCapacity identifies a native lane and its host-wide producer
// budget. LimitBytes is the same shared ceiling on every lane, not additive.
// The sender reserves actual receipt bytes in the volume metadata domain.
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
	if lane.Producer.ID==GovernedObservationProducer{layout,err=NewFiveProducerWindowsLayout(lane.WorkingRoot)}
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

// PlanProducerCapacity binds each native lane to its producer's one shared
// working budget. Sender receipts no longer reserve producer headroom.
// Transitional Security conversion protection is derived from one existing
// rollover within the shared allocation; no separately configurable quota.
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
 // A fifth capacity cannot be silently ignored, and a fifth lane
 // cannot inherit the baseline's budget. Match exact per-volume lanes.
 five:=policies.GovernedObservation!=(ProducerCapacityPolicy{})
 observations:=byProducer[GovernedObservationProducer]
 if five!=(len(observations)>0){return nil,ErrAccountingAccess}
 if five{
  governed:=byProducer[GovernedProducer]
  if len(governed)!=len(observations){return nil,ErrAccountingAccess}
  for _,o:=range observations{
   matched:=false
   for _,g:=range governed{if g.Drive==o.Drive&&g.WorkingRoot==o.WorkingRoot{matched=true;break}}
   if !matched{return nil,ErrAccountingAccess}
  }
 }
 var out []ProducerLaneCapacity
 for _,id:=range policies.producerIDs(){
		lanes:=byProducer[id]
		if len(lanes)==0||id==SecurityProducer&&(len(lanes)!=1||lanes[0].WorkingRoot!=p.Anchor){return nil,ErrAccountingAccess}
		sort.Slice(lanes,func(i,j int)bool{return lanes[i].Drive<lanes[j].Drive})
		policy,_:=policies.For(id)
		limit,_:=policy.Limit()
		for _,lane:=range lanes{
			entry:=ProducerLaneCapacity{Lane:lane,LimitBytes:limit}
			if id==SecurityProducer{entry.ProcessingHeadroomBytes=policy.RolloverBytes}
			if entry.ProcessingHeadroomBytes>=entry.LimitBytes||
				entry.LimitBytes-entry.ProcessingHeadroomBytes<policy.RolloverBytes{
				return nil,fmt.Errorf("FI producer %s has insufficient capacity for %s lane",id,lane.Drive)
			}
			out=append(out,entry)
		}
	}
	return out,nil
}

func SecurityContinuityRootID(nativeRoot string)(string,error){
 id,err:=ProducerAccountingRootID(nativeRoot,SecurityProducer)
 if err!=nil||len(id)+len("\\continuity")>256{return "",ErrAccountingAccess}
 return id+"\\continuity",nil
}
