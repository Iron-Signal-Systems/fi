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
	v:=ProducerCapacityPolicy{RolloverBytes:500<<20,WorkingMultiplier:3}
	return ProducerCapacityPolicies{Collector:v,Governed:v,USN:v,Security:v}
}
func TestIndependentProducerCapacitySharesBudgetAcrossVolumes(t *testing.T){
 placement:=producerCapacityTestPlacement(t)
 plan,err:=PlanProducerCapacity(placement,producerCapacityTestPolicies())
 if err!=nil{t.Fatal(err)}
 if len(plan)!=6{t.Fatalf("wanted six native lanes: %+v",plan)}
 var inventory []AccountedRoot
 headroom:=map[ProducerID]uint64{}
 for _,entry:=range plan{
  id,err:=ProducerLaneID(entry.Lane);if err!=nil{t.Fatal(err)}
  if entry.LimitBytes!=1500<<20{t.Fatalf("lane partition remains: %+v",entry)}
  expected:=uint64(0)
  if entry.Lane.Producer.ID==SecurityProducer{expected=500<<20}
  if entry.ProcessingHeadroomBytes!=expected{t.Fatalf("unexpected derived conversion protection: %+v",entry)}
  headroom[entry.Lane.Producer.ID]+=entry.TransactionHeadroomBytes
  inventory=append(inventory,AccountedRoot{ID:id,VolumeID:entry.Lane.Drive,ProducerID:entry.Lane.Producer.ID,LimitBytes:entry.LimitBytes,MinFreeBytes:8<<30,TransactionHeadroomBytes:entry.TransactionHeadroomBytes,ProcessingHeadroomBytes:entry.ProcessingHeadroomBytes})
 }
 for id,n:=range headroom{if n!=0{t.Fatalf("headroom %s: %d",id,n)}}
 a,err:=NewStorageAccounting(inventory,func(string)(uint64,error){return 100<<30,nil});if err!=nil{t.Fatal(err)}
 r,err:=a.Reserve("G-collector","G",1400<<20);if err!=nil{t.Fatal("idle C capacity not available to G",err)}
 c,err:=a.Reserve("C-collector","C",100<<20);if err!=nil{t.Fatal(err)}
 if _,err=a.Reserve("G-collector","G",1);!errors.Is(err,ErrWorkingCapacity){t.Fatalf("shared cap ignored: %v",err)}
 if err=r.Finish(1400<<20);err!=nil{t.Fatal(err)}
 if err=c.Finish(100<<20);err!=nil{t.Fatal(err)}
 for _,id:=range []string{"C-usn","C-security"}{
  r,err=a.Reserve(id,"C",64<<20);if err!=nil{t.Fatal(err)}
  if err=r.Finish(64<<20);err!=nil{t.Fatal(err)}
 }
 if err=a.CreditVerifiedReclamation("G-collector",1400<<20);err!=nil{t.Fatal(err)}
 r,err=a.Reserve("C-collector","C",1400<<20);if err!=nil{t.Fatal("cross-volume credit not returned",err)}
 if err=r.Finish(0);err!=nil{t.Fatal(err)}
 u,err:=a.Usage("C-security");if err!=nil||u.UsedBytes!=64<<20{t.Fatalf("peer charge changed: %+v %v",u,err)}
}
func TestIndependentProducerCapacityPlanRejectsInvalidOrDuplicateLanes(t *testing.T){
	p:=producerCapacityTestPlacement(t)
	c:=producerCapacityTestPolicies()
	c.Security.WorkingMultiplier=2
	if _,err:=PlanProducerCapacity(p,c);err==nil{t.Fatal("ordinary rollover capacity was silently reduced")}
	c=producerCapacityTestPolicies()
	p.Lanes=append(p.Lanes,p.Lanes[0])
	if _,err:=PlanProducerCapacity(p,c);err==nil{t.Fatal("duplicate producer lane accepted")}
}
