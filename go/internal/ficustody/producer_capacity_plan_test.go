// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import (
	"errors"
	"testing"
)

func producerCapacityTestPlacement(t *testing.T) BoundedPlacement {
	t.Helper()
	p,err:=PlanBoundedPlacement(`C:\FI-Work`,[]BoundedRootSpec{
		{Role:BoundedWorkingRoot,Drive:"C",Path:`C:\FI-Work`,MaxBytes:1500<<20,MinFreeBytes:8<<30},
		{Role:BoundedWorkingRoot,Drive:"G",Path:`G:\FI-Work`,MaxBytes:1500<<20,MinFreeBytes:8<<30},
	},BoundedRootSpec{Role:BoundedSenderPool,Drive:"G",Path:`G:\FI-Pool`,MaxBytes:50<<30,MinFreeBytes:8<<30},[]string{"C","G"},[]string{"G"})
	if err!=nil{t.Fatal(err)}
	return p
}
func producerCapacityTestPolicies()ProducerCapacityPolicies{
	v:=ProducerCapacityPolicy{RolloverBytes:500<<20,WorkingMultiplier:3,TransactionHeadroomBytes:1000<<20}
	return ProducerCapacityPolicies{Collector:v,Governed:v,USN:v,Security:v}
}
func TestIndependentProducerCapacityPlanPreservesExactTotals(t *testing.T){
	placement:=producerCapacityTestPlacement(t)
	policies:=producerCapacityTestPolicies()
	plan,err:=PlanProducerCapacity(placement,policies)
	if err!=nil{t.Fatal(err)}
	if len(plan)!=6{t.Fatalf("wanted six independent volume lanes: %+v",plan)}
	totals:=map[ProducerID]uint64{}
	headroom:=map[ProducerID]uint64{}
	var inventory []AccountedRoot
	ids:=map[string]string{}
	for _,entry:=range plan{
		id,err:=ProducerLaneID(entry.Lane);if err!=nil{t.Fatal(err)}
		ids[id]=id
		totals[entry.Lane.Producer.ID]+=entry.LimitBytes
		headroom[entry.Lane.Producer.ID]+=entry.TransactionHeadroomBytes
		inventory=append(inventory,AccountedRoot{ID:id,VolumeID:entry.Lane.Drive,LimitBytes:entry.LimitBytes,
			MinFreeBytes:8<<30,TransactionHeadroomBytes:entry.TransactionHeadroomBytes})
	}
	for id,total:=range totals{
		if total!=1500<<20||headroom[id]!=1000<<20{t.Fatalf("%s allocated %d, headroom %d",id,total,headroom[id])}
	}
	a,err:=NewStorageAccounting(inventory,func(string)(uint64,error){return 100<<30,nil})
	if err!=nil{t.Fatal(err)}
	// Exhaust one producer lane's ordinary quota on C:. Its peers on the
	// same physical volume must still admit their own independent writes.
	r,err:=a.Reserve(ids["C-collector"],"C",250<<20);if err!=nil{t.Fatal(err)}
	if err=r.Finish(250<<20);err!=nil{t.Fatal(err)}
	if _,err=a.Reserve(ids["C-collector"],"C",1);!errors.Is(err,ErrWorkingCapacity){t.Fatalf("collector quota was not enforced: %v",err)}
	for _,id:=range []string{"C-usn","C-security"}{
		r,err=a.Reserve(ids[id],"C",64<<20);if err!=nil{t.Fatalf("peer %s blocked by collector: %v",id,err)}
		if err=r.Finish(64<<20);err!=nil{t.Fatal(err)}
	}
	// Credit must return to the producer that owns the verified bytes.
	if err=a.CreditVerifiedReclamation(ids["C-collector"],250<<20);err!=nil{t.Fatal(err)}
	u,err:=a.Usage(ids["C-security"]);if err!=nil||u.UsedBytes!=64<<20{t.Fatalf("peer accounting changed: %+v %v",u,err)}
}
func TestIndependentProducerCapacityPlanRejectsInvalidOrDuplicateLanes(t *testing.T){
	p:=producerCapacityTestPlacement(t)
	c:=producerCapacityTestPolicies()
	c.Security.ProcessingHeadroomBytes=1
	if _,err:=PlanProducerCapacity(p,c);err==nil{t.Fatal("ordinary rollover capacity was silently reduced")}
	c=producerCapacityTestPolicies()
	p.Lanes=append(p.Lanes,p.Lanes[0])
	if _,err:=PlanProducerCapacity(p,c);err==nil{t.Fatal("duplicate producer lane accepted")}
}
