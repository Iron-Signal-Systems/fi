// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "testing"
 "context"
 "errors"
 "path/filepath"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)
func TestPoolReclamationScopeUsesInstalledLaneAndNativeRoot(t *testing.T){
 working:=[]ficustody.BoundedRootSpec{
  {Role:ficustody.BoundedWorkingRoot,Drive:"C",Path:`C:\FI-Work`,MaxBytes:100,MinFreeBytes:1},
  {Role:ficustody.BoundedWorkingRoot,Drive:"G",Path:`G:\FI-Work`,MaxBytes:100,MinFreeBytes:1},
 }
 pool:=ficustody.BoundedRootSpec{Role:ficustody.BoundedSenderPool,Drive:"G",Path:`G:\FI-Pool`,MaxBytes:1000,MinFreeBytes:1}
 p,err:=ficustody.PlanBoundedPlacement(working[0].Path,working,pool,[]string{"C","G"},[]string{"G"})
 if err!=nil{t.Fatal(err)}
 c:=StartupConfig{Placement:p,SourceGUIDs:map[string]string{"C":"native-c","G":"native-g"},MaxInventoryNodes:100}
 roots:=[]ficustody.BoundedRootWitness{
  {Spec:working[0],VolumeGUID:"native-c",Identity:ficustody.IndependentObjectWitness{FileIndex:1}},
  {Spec:working[1],VolumeGUID:"native-g",Identity:ficustody.IndependentObjectWitness{FileIndex:2}},
  {Spec:pool,VolumeGUID:"native-g",Identity:ficustody.IndependentObjectWitness{FileIndex:3}},
 }
 s,err:=newPoolReclaimScope(c,roots,"source","G-governed-collector")
 if err!=nil||s.working.Spec!=working[1]||s.pool.Spec!=pool||s.route.ClaimRoot!=s.lane.Producer.FrozenRaw{t.Fatalf("scope %+v %v",s,err)}
 if _,err:=newPoolReclaimScope(c,roots,"source","C-governed-collector");err==nil{t.Fatal("uninstalled lane admitted")}
 if _,err:=newPoolReclaimScope(c,roots,"source","../pool");err==nil{t.Fatal("path input admitted")}
 c.SourceID="source"
 scopes,err:=usnRetentionCoverageScopes(c,roots,"G")
 if err!=nil||len(scopes)!=2{t.Fatal("missing native source and observation routes",err)}
 if scopes[usncapture.RetentionSourceLane].lane.Producer.ID!=ficustody.USNProducer||scopes[usncapture.RetentionObservationLane].lane.Producer.ID!=ficustody.GovernedProducer{t.Fatal("cross-producer custody route")}
 for _,drive:=range []string{"C","Z","../pool","g"}{
  if _,err:=usnRetentionCoverageScopes(c,roots,drive);err==nil{t.Fatalf("uninstalled or noncanonical retention scope %q admitted",drive)}
 }
 roots[1].VolumeGUID="wrong"
 if _,err:=newPoolReclaimScope(c,roots,"source","G-governed-collector");err==nil{t.Fatal("wrong native volume admitted")}
}

func TestNativePoolHandlerRejectsUninstalledScopesBeforeFilesystemAccess(t *testing.T){
 working:=[]ficustody.BoundedRootSpec{
  {Role:ficustody.BoundedWorkingRoot,Drive:"C",Path:`C:\FI-Work`,MaxBytes:100,MinFreeBytes:1},
 }
 pool:=ficustody.BoundedRootSpec{Role:ficustody.BoundedSenderPool,Drive:"C",Path:`C:\FI-Pool`,MaxBytes:1000,MinFreeBytes:1}
 p,err:=ficustody.PlanBoundedPlacement(working[0].Path,working,pool,[]string{"C"},[]string{"C"})
 if err!=nil{t.Fatal(err)}
 c:=StartupConfig{Placement:p,SourceID:"source",SourceGUIDs:map[string]string{"C":"native-c"},MaxInventoryNodes:100}
 roots:=[]ficustody.BoundedRootWitness{
  {Spec:working[0],VolumeGUID:"native-c",Identity:ficustody.IndependentObjectWitness{FileIndex:1,FinalPath:"working"}},
  {Spec:pool,VolumeGUID:"native-c",Identity:ficustody.IndependentObjectWitness{FileIndex:2,FinalPath:"pool"}},
 }
 a,err:=ficustody.NewStorageAccounting([]ficustody.AccountedRoot{
  {ID:"working",VolumeID:"native-c",LimitBytes:100,MinFreeBytes:1},
  {ID:"pool",VolumeID:"native-c",LimitBytes:1000,MinFreeBytes:1},
 },func(string)(uint64,error){return 10000,nil})
 if err!=nil{t.Fatal(err)}
 h,err:=newPoolReclamationHandler(context.Background(),a,c,roots,c.SourceID,"sender")
 if err!=nil{t.Fatal(err)}
 for _,q:=range [][4]string{
  {"collector","pool","C-usn","generation-1"},
  {"sender","working","C-usn","generation-1"},
  {"sender","pool","G-usn","generation-1"},
 }{
  if err:=h(q[0],q[1],q[2],q[3]);!errors.Is(err,ficustody.ErrAccountingAccess){t.Fatalf("unauthorized scope: %v",err)}
 }
 u,err:=a.Usage("pool")
 if err!=nil||u.Poisoned||u.UsedBytes!=0{t.Fatalf("denied request mutated ledger: %+v %v",u,err)}
}

func TestFiveProducerUSNRetirementUsesIndependentObservationCustody(t *testing.T){
 working:=[]ficustody.BoundedRootSpec{
  {Role:ficustody.BoundedWorkingRoot,Drive:"C",Path:`C:\FI-Work`,MaxBytes:100,MinFreeBytes:1},
  {Role:ficustody.BoundedWorkingRoot,Drive:"G",Path:`G:\FI-Work`,MaxBytes:100,MinFreeBytes:1},
 }
 pool:=ficustody.BoundedRootSpec{Role:ficustody.BoundedSenderPool,Drive:"G",Path:`G:\FI-Pool`,MaxBytes:1000,MinFreeBytes:1}
 p,err:=ficustody.PlanFiveProducerBoundedPlacement(working[0].Path,working,pool,[]string{"C","G"},[]string{"G"})
 if err!=nil{t.Fatal(err)}
 c:=StartupConfig{Placement:p,SourceID:"source",SourceGUIDs:map[string]string{"C":"native-c","G":"native-g"},MaxInventoryNodes:100,Writers:ficustody.IndependentWriterSIDs{GovernedObservation:"S-1-5-21-1-2-3-4"}}
 roots:=[]ficustody.BoundedRootWitness{
  {Spec:working[0],VolumeGUID:"native-c",Identity:ficustody.IndependentObjectWitness{FileIndex:1}},
  {Spec:working[1],VolumeGUID:"native-g",Identity:ficustody.IndependentObjectWitness{FileIndex:2}},
  {Spec:pool,VolumeGUID:"native-g",Identity:ficustody.IndependentObjectWitness{FileIndex:3}},
 }
 scopes,err:=usnRetentionCoverageScopes(c,roots,"G")
 if err!=nil||len(scopes)!=2{t.Fatal("missing independent observation custody",err)}
 obs:=scopes[usncapture.RetentionObservationLane]
 if obs.lane.Producer.ID!=ficustody.GovernedObservationProducer||obs.route.ID!="G-governed-observation"{t.Fatal("retirement still depends on baseline")}
 if _,err:=usnRetentionCoverageScopesForPolicy(c,roots,"G",true);err==nil{t.Fatal("governed volume waived observation")}
 only,err:=usnRetentionCoverageScopesForPolicy(c,roots,"C",true)
 if err!=nil||len(only)!=1||only[usncapture.RetentionSourceLane].lane.Producer.ID!=ficustody.USNProducer{t.Fatal("source-only volume rejected",err)}
 c.Writers.GovernedObservation=""
 if _,err:=usnRetentionCoverageScopes(c,roots,"G");err==nil{t.Fatal("fifth lane without identity accepted")}
 c.Writers.GovernedObservation="S-1-5-21-1-2-3-4"
 c.Placement.Lanes=nil
 for _,lane:=range p.Lanes{if lane.Producer.ID!=ficustody.GovernedObservationProducer{c.Placement.Lanes=append(c.Placement.Lanes,lane)}}
 if _,err:=usnRetentionCoverageScopes(c,roots,"G");err==nil{t.Fatal("missing fifth lane fell back to baseline")}
 if _,err:=usnRetentionCoverageScopesForPolicy(c,roots,"G",true);err==nil{t.Fatal("missing fifth lane waived observation")}
}


func TestSpilloverScopeCreditsPhysicalPartitionNotWorkingRoot(t *testing.T){
 c,roots,_,_,ids:=spilloverGrantFixture(t)
 c.SharedSpillover=true
 c.SourceID="source"
 for _,lane:=range c.Placement.Lanes{
  id:=lane.Drive+"-"+string(lane.Producer.ID)
  s,err:=newSpilloverReclaimScope(c,roots,c.SourceID,id)
  if err!=nil{t.Fatal(err)}
  if !s.spillover||s.route.ID!=id+"-spillover"||s.workingRootID()!=ids[id]||s.metadataRootID()!=ids[id]{t.Fatalf("wrong accounting domain for %s: %+v",id,s)}
  if filepath.Dir(s.route.Spool)!=filepath.Dir(s.route.ClaimRoot)||filepath.Base(s.route.Spool)!="spool"||filepath.Base(s.route.ClaimRoot)!="generation-raw"{t.Fatal("spillover claim crosses partition")}
  primary,err:=newPoolReclaimScope(c,roots,c.SourceID,id)
  if err!=nil||primary.workingRootID()==s.workingRootID()||primary.metadataRootID()==s.metadataRootID(){t.Fatal("spillover used working ledger",err)}
 }
 if _,err:=newSpilloverReclaimScope(c,roots,c.SourceID,"G-foreign");err==nil{t.Fatal("uninstalled scope accepted")}
 c.SharedSpillover=false
 if _,err:=newSpilloverReclaimScope(c,roots,c.SourceID,"G-usn");err==nil{t.Fatal("disabled scope accepted")}
}

func TestSpilloverPoolHandlerRejectsCrossRootAndUnknownLanes(t *testing.T){
 c,roots,_,pool,ids:=spilloverGrantFixture(t)
 c.SharedSpillover=true
 a,err:=ficustody.NewStorageAccounting(pool,func(string)(uint64,error){return 200<<30,nil})
 if err!=nil{t.Fatal(err)}
 h,err:=newPoolReclamationHandler(context.Background(),a,c,roots,"source","sender")
 if err!=nil{t.Fatal(err)}
 for _,q:=range [][4]string{
  {"producer",pool[0].ID,"G-usn-spillover","generation-1"},
  {"sender",ids["G-usn"],"G-usn-spillover","generation-1"},
  {"sender",pool[0].ID,"Z-usn-spillover","generation-1"},
  {"sender",pool[0].ID,"G-usn-spillover-spillover","generation-1"},
 }{
  if err:=h(q[0],q[1],q[2],q[3]);!errors.Is(err,ficustody.ErrAccountingAccess){t.Fatalf("unexpected scope admission %v: %v",q,err)}
 }
 u,err:=a.SharedPoolUsage(pool[0].ID)
 if err!=nil||u.UsedBytes!=0||u.ReservedBytes!=0{t.Fatal("rejected request changed pool",u,err)}
}
