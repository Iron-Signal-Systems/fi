// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package config

import (
 "strings"
 "testing"
 "time"
)

func TestBoundedStorageProposal(t *testing.T){
 base:=adaptiveProposalFixture()+"collector.workers_max = 16\n"
 prior,err:=ParseDeploymentProposal(strings.NewReader(base))
 if err!=nil{t.Fatal(err)}
 root:=prior.Storage.CustodyRoot
 drive:=strings.ToUpper(root[:1])
 // Choose a distinct volume for sender backlog unless the fixture's
 // governed root already uses it. A sibling root is always separate.
 settings:="storage.working.rollover_multiplier = 3\n"+
 "storage.volume."+drive+".root = "+root+"\n"+
 "storage.volume."+drive+".rollover_size = 500M\n"+
 "storage.volume."+drive+".min_free = 8G\n"
 seen:=map[string]bool{drive:true}
 for _,g:=range prior.GovernedRoots{
  d:=strings.ToUpper(g[:1])
  if seen[d]{continue}
  seen[d]=true
  settings+="storage.volume."+d+".root = "+d+":\\FI-Bounded-Work\n"+
   "storage.volume."+d+".rollover_size = 500M\n"+
   "storage.volume."+d+".min_free = 8G\n"
 }
 settings+="sender.pool.path = Z:\\FI-Bounded-Sender\n"+
 "sender.pool.mode = time\n"+
 "sender.pool.outage_window = 24h\n"+
 "sender.pool.max_size = 50G\n"+
 "sender.delivery_workers = 4\n"
 // All four allocations are explicit; omission of one must not fall
 // back to the physical volume's shared budget.
 capacity:=""
 for _,p:=range []string{"collector","governed","usn","security"}{
  capacity+="storage.producer."+p+".rollover_size = 500M\n"+
   "storage.producer."+p+".rollover_multiplier = 3\n"
 }
 independent,err:=ParseDeploymentProposal(strings.NewReader(base+settings+capacity))
 if err!=nil{t.Fatal(err)}
 if !independent.BoundedStorage.IndependentProducerCapacityConfigured()||independent.BoundedStorage.ProducerCapacity.USN.RolloverBytes!=500<<20{t.Fatal("independent storage policy lost")}
 for _,bad:=range []string{
  strings.Replace(capacity,"storage.producer.security.rollover_size = 500M\n","",1),
  strings.Replace(capacity,"storage.producer.usn.rollover_multiplier = 3","storage.producer.usn.rollover_multiplier = 2",1),
  capacity+"storage.producer.collector.transaction_headroom = 500M\n",
  capacity+"storage.producer.security.processing_headroom = 128M\n",
  capacity+"storage.producer.sender.rollover_size = 500M\n",
 }{if _,err:=ParseDeploymentProposal(strings.NewReader(base+settings+bad));err==nil{t.Fatal("invalid independent capacity accepted")}}
 cfg,err:=ParseDeploymentProposal(strings.NewReader(base+settings))
 if err!=nil{t.Fatal(err)}
 b:=cfg.BoundedStorage
 if b.RecoveryMembers!=0{t.Fatal("bulk recovery unexpectedly enabled for old receiver")}
 enabled,err:=ParseDeploymentProposal(strings.NewReader(base+settings+"sender.generation_recovery_max_members = 8\n"))
 if err!=nil||enabled.BoundedStorage.RecoveryMembers!=8{t.Fatal("configured recovery members lost",err)}
 for _,bad:=range []string{"1","33","-1"}{
  if _,err:=ParseDeploymentProposal(strings.NewReader(base+settings+"sender.generation_recovery_max_members = "+bad+"\n"));err==nil{t.Fatal("invalid generation recovery limit admitted",bad)}
 }
 if b.WorkingMultiplier!=3||b.DeliveryWorkers!=4||b.PoolMaxSize!=50<<30||b.PoolOutageWindow!=24*time.Hour{t.Fatalf("wrong config: %+v",b)}
 for _,v:=range b.Volumes{
  n,err:=WorkingStorageLimit(v.RolloverSize,b.WorkingMultiplier)
  if err!=nil||n!=1500<<20{t.Fatalf("wrong volume bound: %d %v",n,err)}
 }
 for _,bad:=range []string{
  strings.Replace(settings,"sender.delivery_workers = 4","sender.delivery_workers = 17",1),
  strings.Replace(settings,"sender.pool.path = Z:\\FI-Bounded-Sender","sender.pool.path = "+root,1),
  strings.Replace(settings,"sender.pool.mode = time","sender.pool.mode = size",1),
  strings.Replace(settings,"sender.pool.max_size = 50G","sender.pool.max_size = 0",1),
  strings.Replace(settings,"storage.working.rollover_multiplier = 3","storage.working.rollover_multiplier = 2",1),
 }{
  if _,err:=ParseDeploymentProposal(strings.NewReader(base+bad));err==nil{t.Fatalf("accepted invalid storage proposal %s",bad)}
 }
 installed:=independentStorageFixture()+"\ncollector.workers_max = 16\nstorage.security_writer_sid = S-1-5-21-111-222-333-1005\n"+settings
 runtime,err:=Parse(strings.NewReader(installed))
 if err!=nil{t.Fatalf("bounded installed runtime: %v",err)}
 if !runtime.BoundedStorage.Configured()||runtime.BoundedStorage.WorkingMultiplier!=3||runtime.BoundedStorage.DeliveryWorkers!=4||!runtime.ProducerResources.Configured(){t.Fatal("installed bounded configuration lost approved settings")}
 for _,bad:=range []string{
  strings.Replace(installed,"storage.security_writer_sid = S-1-5-21-111-222-333-1005","",1),
  strings.Replace(installed,"storage.security_writer_sid = S-1-5-21-111-222-333-1005","storage.security_writer_sid = S-1-5-21-111-222-333-1001",1),
 }{
  if _,err:=Parse(strings.NewReader(bad));err==nil{t.Fatal("bounded runtime accepted absent or shared Security identity")}
 }
}

func TestBoundedStorageTimeCapacity(t *testing.T){
 b:=BoundedStorageSettings{PoolMode:"time",PoolOutageWindow:24*time.Hour,PoolMaxSize:50<<30}
 got,err:=b.EstimatePoolCapacity(125<<20,5*time.Minute)
 if err!=nil||!got.Measured||got.ExceedsHardLimit||got.Required!=36000<<20||got.Limit!=got.Required{t.Fatalf("time sizing: %+v %v",got,err)}
 got,err=b.EstimatePoolCapacity(250<<20,5*time.Minute)
 if err!=nil||!got.ExceedsHardLimit||got.Limit!=50<<30{t.Fatalf("hard cap: %+v %v",got,err)}
 got,err=b.EstimatePoolCapacity(0,0)
 if err!=nil||got.Measured||got.Limit!=50<<30{t.Fatalf("unmeasured capacity: %+v %v",got,err)}
 b.PoolMode="size";b.PoolOutageWindow=0
 got,err=b.EstimatePoolCapacity(1,time.Hour)
 if err!=nil||got.Limit!=b.PoolMaxSize{t.Fatalf("fixed cap: %+v %v",got,err)}
}


func TestSharedSpilloverExplicitBooleanAndTopology(t *testing.T){
 var b BoundedStorageSettings
 if b.SharedSpillover||b.Configured(){t.Fatal("unconfigured storage activated")}
 for _,raw:=range []string{"true","false","true"}{
  handled,err:=assignBoundedStorageSetting(&b,"sender.pool.shared_spillover",raw)
  if err!=nil||!handled||b.SharedSpillover!=(raw=="true"){t.Fatal("wrong explicit selection",raw,err)}
 }
 for _,raw:=range []string{"1","yes","TRUE",""}{
  if handled,err:=assignBoundedStorageSetting(&b,"sender.pool.shared_spillover",raw);!handled||err==nil{t.Fatal("invalid selection",raw)}
 }
 if !b.Configured(){t.Fatal("spillover-only config silently ignored")}
 if err:=validateBoundedStorage(&Config{BoundedStorage:b},true);err==nil{t.Fatal("incomplete spillover topology accepted")}
}
