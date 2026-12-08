// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "errors"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

func spilloverGrantFixture(t *testing.T)(StartupConfig,[]ficustody.BoundedRootWitness,map[string]string,[]ficustody.AccountedRoot,map[string]string){
 t.Helper()
 c,roots:=independentCapacityFixture(t)
 p,err:=ficustody.PlanFiveProducerBoundedPlacement(c.Placement.Anchor,c.Placement.Working,c.Placement.SenderPool,[]string{"C","G"},[]string{"G"})
 if err!=nil{t.Fatal(err)}
 c.Placement=p
 c.MaxGenerationBytes=128<<20
 c.ProducerCapacity.GovernedObservation=c.ProducerCapacity.Governed
 principals:=map[string]string{}
 for _,role:=range writerRolesForPlacement(p){principals[role]=role}
 pool:=roots[len(roots)-1]
 poolID:=strings.ToLower(pool.Identity.FinalPath)
 makeRoot:=func(id string)ficustody.AccountedRoot{return ficustody.AccountedRoot{ID:id,VolumeID:strings.ToLower(pool.VolumeGUID),SharedPoolID:poolID,LimitBytes:pool.Spec.MaxBytes,MinFreeBytes:pool.Spec.MinFreeBytes}}
 inv:=[]ficustody.AccountedRoot{makeRoot(poolID)}
 ids:=map[string]string{}
 partitions,err:=ficustody.PlanSpilloverPartitions(p);if err!=nil{t.Fatal(err)}
 for _,part:=range partitions{
  id:=poolID+"\\"+ficustody.SpilloverDirectoryName+"\\"+strings.ToLower(filepath.Base(part.Path))
  inv=append(inv,makeRoot(id))
  ids[part.Lane.Drive+"-"+string(part.Lane.Producer.ID)]=id
 }
 if err:=applySharedPoolDrainWorkspace(c,roots,inv);err!=nil{t.Fatal(err)}
 return c,roots,principals,inv,ids
}

func TestSharedSpilloverGrantsExactSessionIsolation(t *testing.T){
 c,roots,principals,pool,ids:=spilloverGrantFixture(t)
 grants,err:=sharedSpilloverGrants(c,roots,principals,pool);if err!=nil{t.Fatal(err)}
 inventory:=append([]ficustody.AccountedRoot(nil),pool...)
 plan,err:=ficustody.PlanProducerCapacity(c.Placement,c.ProducerCapacity);if err!=nil{t.Fatal(err)}
 for _,w:=range roots[:len(roots)-1]{
  volume:=strings.ToLower(w.VolumeGUID)
  inventory=append(inventory,ficustody.AccountedRoot{ID:strings.ToLower(w.Identity.FinalPath),VolumeID:volume,LimitBytes:w.Spec.MaxBytes,MinFreeBytes:w.Spec.MinFreeBytes})
  for _,entry:=range plan{
   lane:=entry.Lane
   if lane.WorkingRoot!=w.Spec.Path{continue}
   id,err:=ficustody.ProducerAccountingRootID(w.Identity.FinalPath,lane.Producer.ID);if err!=nil{t.Fatal(err)}
   inventory=append(inventory,ficustody.AccountedRoot{ID:id,VolumeID:volume,ProducerID:lane.Producer.ID,LimitBytes:entry.LimitBytes,MinFreeBytes:w.Spec.MinFreeBytes,TransactionHeadroomBytes:entry.TransactionHeadroomBytes,ProcessingHeadroomBytes:entry.ProcessingHeadroomBytes})
   if lane.Producer.ID==ficustody.SecurityProducer{
    id,err:=ficustody.SecurityContinuityRootID(w.Identity.FinalPath);if err!=nil{t.Fatal(err)}
    inventory=append(inventory,ficustody.AccountedRoot{ID:id,VolumeID:volume,LimitBytes:w.Spec.MaxBytes,MinFreeBytes:w.Spec.MinFreeBytes})
   }
  }
 }
 a,err:=ficustody.NewStorageAccounting(inventory,func(string)(uint64,error){return 200<<30,nil});if err!=nil{t.Fatal(err)}
 sessions,err:=ficustody.NewAccountingSessions(a,grants);if err!=nil{t.Fatal(err)}
 for _,role:=range writerRolesForPlacement(c.Placement){
  s,err:=sessions.OpenAuthenticated(principals[role]);if err!=nil{t.Fatal(err)}
  for _,lane:=range c.Placement.Lanes{
   root:=ids[lane.Drive+"-"+string(lane.Producer.ID)]
   if root==""{t.Fatal("missing spillover root")}
   id,err:=s.Reserve(root,1)
   if role==roleForProducer(lane.Producer.ID)||role=="FISender"{
    if err!=nil{t.Fatal("owner denied",role,err)}
    if err:=s.Finish(id,1);err!=nil{t.Fatal(err)}
    if _,err:=s.ReserveProcessing(root,1);!errors.Is(err,ficustody.ErrAccountingAccess){t.Fatal("protected processing grant leaked",err)}
   }else{
    if !errors.Is(err,ficustody.ErrAccountingAccess){t.Fatal("peer reservation admitted",role,root,err)}
    if _,err:=s.Usage(root);!errors.Is(err,ficustody.ErrAccountingAccess){t.Fatal("peer usage admitted",err)}
    if err:=s.Poison(root);!errors.Is(err,ficustody.ErrAccountingAccess){t.Fatal("peer poison admitted",err)}
   }
  }
  id,err:=s.ReserveProcessing(pool[0].ID,1)
  if role=="FISender"{if err!=nil{t.Fatal(err)};if err:=s.Finish(id,1);err!=nil{t.Fatal(err)}}else if !errors.Is(err,ficustody.ErrAccountingAccess){t.Fatal("producer accessed normal delivery",err)}
  if err:=s.Close();err!=nil{t.Fatal(err)}
 }
 u,err:=a.SharedPoolUsage(pool[0].ID)
 if err!=nil||u.UsedBytes!=uint64(2*len(pool)-1)||u.ReservedBytes!=0{t.Fatal(u,err)}
}

func TestSharedSpilloverGrantsRejectMalformedInventory(t *testing.T){
 c,roots,principals,pool,_:=spilloverGrantFixture(t)
 cases:=[]func([]ficustody.AccountedRoot){
  func(v []ficustody.AccountedRoot){v[1].ID=v[0].ID},
  func(v []ficustody.AccountedRoot){v[1].ID+="\\foreign"},
  func(v []ficustody.AccountedRoot){v[1].SharedPoolID="independent"},
  func(v []ficustody.AccountedRoot){v[1].LimitBytes++},
  func(v []ficustody.AccountedRoot){v[1].MinFreeBytes++},
  func(v []ficustody.AccountedRoot){v[1].VolumeID="wrong"},
  func(v []ficustody.AccountedRoot){v[1].ProducerID=ficustody.USNProducer},
  func(v []ficustody.AccountedRoot){v[1].TransactionHeadroomBytes=1},
 }
 for i,change:=range cases{
  v:=append([]ficustody.AccountedRoot(nil),pool...);change(v)
  if _,err:=sharedSpilloverGrants(c,roots,principals,v);!errors.Is(err,ficustody.ErrAccountingAccess){t.Fatalf("case %d: %v",i,err)}
 }
 if _,err:=sharedSpilloverGrants(c,roots,principals,pool[:len(pool)-1]);err==nil{t.Fatal("missing partition admitted")}
 principals[observationWriterRole]=principals["FIUSNEngine"]
 if _,err:=sharedSpilloverGrants(c,roots,principals,pool);err==nil{t.Fatal("shared service identity admitted")}
}
