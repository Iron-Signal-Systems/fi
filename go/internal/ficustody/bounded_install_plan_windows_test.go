// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
 "strings"
 "testing"
 "golang.org/x/sys/windows"
)

func TestBoundedInstallPlanExactVolumeRoles(t *testing.T){
 working,pool:=placementFixture()
 p,err:=PlanBoundedPlacement(`C:\FI\custody`,working,pool,[]string{"C","G"},[]string{"G"})
 if err!=nil{t.Fatal(err)}
 s:=independentACLFixture()
 s.Security="S-1-5-21-111111111-222222222-333333333-1005"
 objects,err:=BoundedInstallPlan(p,s)
 if err!=nil{t.Fatal(err)}
 seen:=map[string]bool{}
 pools,locks,captures,retirement,cleanupLocks:=0,0,0,0,0
 for _,entry:=range objects{
  o:=entry.Object
  k:=strings.ToLower(o.Path)
  if seen[k]{t.Fatal("duplicate object")}
  seen[k]=true
  if _,err:=windows.SecurityDescriptorFromString(o.SDDL);err!=nil{t.Fatal(err)}
  if strings.Contains(k,`\sender\stage`){t.Fatal("legacy stage provisioned")}
  if entry.Root.Role==BoundedSenderPool{pools++;if o.Path!=pool.Path{t.Fatal("wrong pool")}}
  if o.LeafRole==ACLPublicationLock{locks++;if o.Directory{t.Fatal("lock must be file")}}
  if o.LeafRole==ACLProducerCapture{captures++}
  if o.LeafRole==ACLBoundedCleanupLock{cleanupLocks++;if o.Directory||entry.Root.Role!=BoundedWorkingRoot{t.Fatal("wrong cleanup lock")}}
  if o.LeafRole==ACLBoundedRetirementState{retirement++;if !o.Directory||entry.Root.Role!=BoundedWorkingRoot{t.Fatal("wrong retirement state location")}}
  if entry.Root.Drive=="G"&&o.Producer==SecurityProducer{t.Fatal("duplicated Security")}
  if entry.Root.Drive=="C"&&o.Producer==GovernedProducer{t.Fatal("unexpected governed lane")}
 }
 if retirement!=2||cleanupLocks!=2{t.Fatal("missing authority-owned per-volume state")}
 if pools!=1||locks!=6||captures!=3{t.Fatalf("pools=%d locks=%d captures=%d",pools,locks,captures)}
 if !seen[strings.ToLower(p.SenderState)]{t.Fatal("missing sender state")}
 p.Lanes[0].Producer.Spool=p.Lanes[1].Producer.Spool
 if _,err:=BoundedInstallPlan(p,s);err==nil{t.Fatal("tampered producer layout admitted")}
}

func TestFiveProducerBoundedInstallPlanRequiresExactIdentity(t *testing.T){
 working,pool:=placementFixture()
 p,err:=PlanFiveProducerBoundedPlacement(`C:\FI\custody`,working,pool,[]string{"C","G"},[]string{"G"})
 if err!=nil{t.Fatal(err)}
 s:=independentACLFixture()
 s.Security="S-1-5-21-111111111-222222222-333333333-1005"
 if _,err:=BoundedInstallPlan(p,s);err==nil{t.Fatal("five-lane plan accepted without observation identity")}
 s.GovernedObservation="S-1-5-21-111111111-222222222-333333333-1006"
 objects,err:=BoundedInstallPlan(p,s);if err!=nil{t.Fatal(err)}
 found:=0
 for _,entry:=range objects{
  o:=entry.Object
  if _,err:=windows.SecurityDescriptorFromString(o.SDDL);err!=nil{t.Fatal(err)}
  if o.Producer!=GovernedObservationProducer{continue}
  found++
  if entry.Root.Drive!="G"||o.LeafRole==ACLProducerCapture{t.Fatal("invalid observation placement")}
 }
 if found!=7{t.Fatalf("expected parent and six leaves, got %d",found)}
 old,err:=PlanBoundedPlacement(p.Anchor,working,pool,[]string{"C","G"},[]string{"G"});if err!=nil{t.Fatal(err)}
 if _,err:=BoundedInstallPlan(old,s);err==nil{t.Fatal("unused observation identity accepted")}
 s.GovernedObservation=s.Governed
 if _,err:=BoundedInstallPlan(p,s);err==nil{t.Fatal("shared governed identity accepted")}
}
