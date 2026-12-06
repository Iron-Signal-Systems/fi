// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "errors"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

func independentCapacityFixture(t *testing.T)(StartupConfig,[]ficustody.BoundedRootWitness){
 t.Helper()
 working:=[]ficustody.BoundedRootSpec{
  {Role:ficustody.BoundedWorkingRoot,Drive:"C",Path:`C:\FI-Work`,MaxBytes:1500<<20,MinFreeBytes:8<<30},
  {Role:ficustody.BoundedWorkingRoot,Drive:"G",Path:`G:\FI-Work`,MaxBytes:1500<<20,MinFreeBytes:8<<30},
 }
 pool:=ficustody.BoundedRootSpec{Role:ficustody.BoundedSenderPool,Drive:"G",Path:`G:\FI-Pool`,MaxBytes:50<<30,MinFreeBytes:8<<30}
 p,err:=ficustody.PlanBoundedPlacement(working[0].Path,working,pool,[]string{"C","G"},[]string{"G"})
 if err!=nil{t.Fatal(err)}
 cGUID:=`\\?\Volume{11111111-1111-1111-1111-111111111111}\`
 gGUID:=`\\?\Volume{22222222-2222-2222-2222-222222222222}\`
 roots:=[]ficustody.BoundedRootWitness{
  {Spec:working[0],VolumeGUID:cGUID,Identity:ficustody.IndependentObjectWitness{FileIndex:1,FinalPath:cGUID+"FI-Work"}},
  {Spec:working[1],VolumeGUID:gGUID,Identity:ficustody.IndependentObjectWitness{FileIndex:2,FinalPath:gGUID+"FI-Work"}},
  {Spec:pool,VolumeGUID:gGUID,Identity:ficustody.IndependentObjectWitness{FileIndex:3,FinalPath:gGUID+"FI-Pool"}},
 }
 policy:=ficustody.ProducerCapacityPolicy{RolloverBytes:500<<20,WorkingMultiplier:3}
 policies:=ficustody.ProducerCapacityPolicies{Collector:policy,Governed:policy,USN:policy,Security:policy}
 return StartupConfig{Placement:p,ProducerCapacity:policies,SourceGUIDs:map[string]string{"C":cGUID,"G":gGUID},SourceID:"fixture",MaxInventoryNodes:1000},roots
}

func TestIndependentPlacementGrantsAndSettlementIsolation(t *testing.T){
 c,roots:=independentCapacityFixture(t)
 principals:=map[string]string{}
 for _,role:=range storageWriterRoles{principals[role]=role}
 grants,err:=independentPlacementGrants(c,roots,principals)
 if err!=nil{t.Fatal(err)}
 plan,err:=ficustody.PlanProducerCapacity(c.Placement,c.ProducerCapacity)
 if err!=nil{t.Fatal(err)}
 var inventory []ficustody.AccountedRoot
 ids:=map[string]string{}
 for _,w:=range roots{inventory=append(inventory,ficustody.AccountedRoot{ID:strings.ToLower(w.Identity.FinalPath),VolumeID:strings.ToLower(w.VolumeGUID),LimitBytes:w.Spec.MaxBytes,MinFreeBytes:w.Spec.MinFreeBytes})}
 for _,entry:=range plan{
  lane:=entry.Lane
  for _,w:=range roots{
   if w.Spec.Path!=lane.WorkingRoot{continue}
   id,err:=ficustody.ProducerAccountingRootID(w.Identity.FinalPath,lane.Producer.ID);if err!=nil{t.Fatal(err)}
   ids[lane.Drive+"-"+string(lane.Producer.ID)]=id
   if lane.Producer.ID==ficustody.SecurityProducer{
    stateID,err:=ficustody.SecurityContinuityRootID(w.Identity.FinalPath);if err!=nil{t.Fatal(err)}
    ids["security-continuity"]=stateID
    inventory=append(inventory,ficustody.AccountedRoot{ID:stateID,VolumeID:strings.ToLower(w.VolumeGUID),LimitBytes:w.Spec.MaxBytes,MinFreeBytes:w.Spec.MinFreeBytes})
   }
   inventory=append(inventory,ficustody.AccountedRoot{ID:id,VolumeID:strings.ToLower(w.VolumeGUID),ProducerID:entry.Lane.Producer.ID,LimitBytes:entry.LimitBytes,MinFreeBytes:w.Spec.MinFreeBytes,TransactionHeadroomBytes:entry.TransactionHeadroomBytes,ProcessingHeadroomBytes:entry.ProcessingHeadroomBytes})
  }
 }
 a,err:=ficustody.NewStorageAccounting(inventory,func(string)(uint64,error){return 100<<30,nil});if err!=nil{t.Fatal(err)}
 sessions,err:=ficustody.NewAccountingSessions(a,grants);if err!=nil{t.Fatal(err)}
 collector,_:=sessions.OpenAuthenticated("FICollector")
 security,_:=sessions.OpenAuthenticated("FISecurityEngine")
 sender,_:=sessions.OpenAuthenticated("FISender")
 if collector==nil||security==nil||sender==nil{t.Fatal("missing session")}
 own,peer:=ids["C-collector"],ids["C-security"]
 if _,err:=collector.Reserve(peer,1);!errors.Is(err,ficustody.ErrAccountingAccess){t.Fatal("collector accessed peer quota",err)}
 if _,err:=security.Usage(own);!errors.Is(err,ficustody.ErrAccountingAccess){t.Fatal("security accessed peer quota",err)}
 if _,err:=collector.Reserve(strings.ToLower(roots[0].Identity.FinalPath),1);!errors.Is(err,ficustody.ErrAccountingAccess){t.Fatal("producer accessed metadata quota",err)}
 id,err:=collector.Reserve(own,1500<<20);if err!=nil{t.Fatal(err)}
 if err:=collector.Finish(id,1500<<20);err!=nil{t.Fatal(err)}
 if _,err:=collector.Reserve(own,1);!errors.Is(err,ficustody.ErrWorkingCapacity){t.Fatal("collector ordinary quota not enforced",err)}
 id,err=security.ReserveProcessing(peer,64<<20);if err!=nil{t.Fatal("peer processing blocked",err)}
 if err:=security.Finish(id,64<<20);err!=nil{t.Fatal(err)}
 stateID:=ids["security-continuity"]
 if _,err:=collector.Reserve(stateID,1);!errors.Is(err,ficustody.ErrAccountingAccess){t.Fatal("collector can reserve Security state",err)}
 if _,err:=sender.Reserve(stateID,1);!errors.Is(err,ficustody.ErrAccountingAccess){t.Fatal("sender can reserve Security state",err)}
 id,err=security.Reserve(stateID,8<<20);if err!=nil{t.Fatal(err)}
 if err:=security.Finish(id,8<<20);err!=nil{t.Fatal(err)}
 if _,err=sender.Reserve(own,1);!errors.Is(err,ficustody.ErrWorkingCapacity){t.Fatal("sender bypassed producer payload budget",err)}
 for _,w:=range roots[:2]{
  id,err=sender.Reserve(strings.ToLower(w.Identity.FinalPath),8<<20)
  if err!=nil{t.Fatal("full producer blocked sender metadata",err)}
  if err:=sender.Finish(id,0);err!=nil{t.Fatal(err)}
 }
 if err:=a.CreditVerifiedReclamation(own,1500<<20);err!=nil{t.Fatal(err)}
 u,err:=a.Usage(peer);if err!=nil||u.UsedBytes!=64<<20{t.Fatalf("wrong peer charge: %+v %v",u,err)}
 if err:=collector.Close();err!=nil{t.Fatal(err)}
 if err:=security.Close();err!=nil{t.Fatal(err)}
 if err:=sender.Close();err!=nil{t.Fatal(err)}
}

func TestIndependentLaneBindingRejectsWrongLimitAndHeadroom(t *testing.T){
 c,roots:=independentCapacityFixture(t)
 lane,err:=c.Placement.Lane("C",ficustody.ServerProducer);if err!=nil{t.Fatal(err)}
 witness:=ficustody.BoundedRuntimeLaneWitness{Lane:lane,Root:roots[0]}
 fake:=&capacityFixture{usage:ficustody.StorageUsage{LimitBytes:1500<<20,MinFreeBytes:8<<30}}
 s:=&CapacitySession{client:fake}
 cap,err:=s.bindAdmittedLane(c,witness)
 if err!=nil||cap.root!=strings.ToLower(roots[0].Identity.FinalPath)+"\\collector"{t.Fatalf("wrong binding %+v %v",cap,err)}
 fake.usage.LimitBytes=750<<20
 if _,err:=s.bindAdmittedLane(c,witness);!errors.Is(err,ficustody.ErrAccountingAccess){t.Fatal("obsolete partition accepted",err)}
 fake.usage.LimitBytes=1500<<20
 fake.usage.TransactionHeadroomBytes++
 if _,err:=s.bindAdmittedLane(c,witness);!errors.Is(err,ficustody.ErrAccountingAccess){t.Fatal("wrong transaction headroom accepted",err)}
}

func TestFiveProducerGrantsRequireDistinctObservationPrincipal(t *testing.T){
 c,roots:=independentCapacityFixture(t)
 p,err:=ficustody.PlanFiveProducerBoundedPlacement(c.Placement.Anchor,c.Placement.Working,c.Placement.SenderPool,[]string{"C","G"},[]string{"G"})
 if err!=nil{t.Fatal(err)}
 c.Placement=p;c.ProducerCapacity.GovernedObservation=c.ProducerCapacity.Governed
 principals:=map[string]string{}
 for _,role:=range storageWriterRoles{principals[role]=role}
 if _,err:=independentPlacementGrants(c,roots,principals);err==nil{t.Fatal("missing observation principal admitted")}
 principals[observationWriterRole]=principals["FIGovernedRootCollector"]
 if _,err:=independentPlacementGrants(c,roots,principals);err==nil{t.Fatal("shared principal admitted")}
 principals[observationWriterRole]=observationWriterRole
 grants,err:=independentPlacementGrants(c,roots,principals);if err!=nil{t.Fatal(err)}
 if len(grants)!=6{t.Fatalf("wrong writer inventory: %d",len(grants))}
 own,err:=ficustody.ProducerAccountingRootID(roots[1].Identity.FinalPath,ficustody.GovernedObservationProducer);if err!=nil{t.Fatal(err)}
 for _,g:=range grants{
  found:=false
  for _,id:=range g.Roots{if id==own{found=true}}
  if found!=(g.Principal==observationWriterRole||g.Principal=="FISender"){t.Fatalf("unexpected observation grant: %+v",g)}
  if g.Principal==observationWriterRole&&(len(g.Roots)!=1||len(g.ProcessingRoots)!=0||len(g.TransactionRoots)!=0){t.Fatal("observation has unrelated quota authority")}
 }
}
