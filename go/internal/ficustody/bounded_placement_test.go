// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import (
 "strings"
 "testing"
)

func placementFixture()([]BoundedRootSpec,BoundedRootSpec){
 return []BoundedRootSpec{
  {Role:BoundedWorkingRoot,Drive:"G",Path:`G:\FI-Work`,MaxBytes:1500<<20,MinFreeBytes:8<<30},
  {Role:BoundedWorkingRoot,Drive:"C",Path:`C:\FI\custody`,MaxBytes:1500<<20,MinFreeBytes:8<<30},
 },BoundedRootSpec{Role:BoundedSenderPool,Drive:"G",Path:`G:\FI-Sender`,MaxBytes:50<<30,MinFreeBytes:8<<30}
}
func TestBoundedPlacementIndependentSourceLanes(t *testing.T){
 working,pool:=placementFixture()
 p,err:=PlanBoundedPlacement(`C:\FI\custody`,working,pool,[]string{"C","G"},[]string{"G","G"})
 if err!=nil{t.Fatal(err)}
 if len(p.Lanes)!=6||p.SenderPool!=pool||p.SenderState!=`C:\FI\custody\sender\state`{t.Fatalf("placement: %+v",p)}
 seen:=map[string]bool{}
 for _,lane:=range p.Lanes{
  x:=lane.Producer
  if x.SenderStage!=""||seen[strings.ToLower(x.Root)]{t.Fatalf("duplicate or private sender stage: %+v",x)}
  seen[strings.ToLower(x.Root)]=true
  for _,path:=range []string{x.Root,x.State,x.Work,x.Spool,x.Release,x.PublicationLock,x.FrozenRaw}{
   if !strings.HasPrefix(path,lane.WorkingRoot+`\`)||path[:1]!=lane.Drive{t.Fatalf("misplaced %q",path)}
  }
 }
 if _,err:=p.Lane("C",GovernedProducer);err==nil{t.Fatal("unexpected governed lane")}
 if _,err:=p.Lane("G",SecurityProducer);err==nil{t.Fatal("duplicated host-wide Security")}
 u,err:=p.Lane("G",USNProducer);if err!=nil||u.Producer.Capture!=`G:\FI-Work\usn\capture`{t.Fatalf("USN placement: %+v %v",u,err)}
}
func TestBoundedPlacementRejectsIncompleteSourceInventory(t *testing.T){
 working,pool:=placementFixture()
 for _,sources:=range [][]string{{"C","G","D"},{"G"},{"C","C","G"}}{
  if _,err:=PlanBoundedPlacement(`C:\FI\custody`,working,pool,sources,[]string{"G"});err==nil{t.Fatalf("invalid sources accepted: %v",sources)}
 }
 if _,err:=PlanBoundedPlacement(`C:\FI\custody`,working,pool,[]string{"C"},[]string{"G"});err==nil{t.Fatal("governed source absent")}
 if _,err:=PlanBoundedPlacement(`C:\Other`,working,pool,[]string{"C","G"},[]string{"G"});err==nil{t.Fatal("unconfigured anchor")}
}
