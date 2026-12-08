// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package config

import (
 "strings"
 "testing"
)

func TestGovernedObservationIndependentConfigContract(t *testing.T){
 var p ProducerResourceSettings
 for k,v:=range map[string]string{"governed_observation.workers_min":"2","governed_observation.workers_max":"4","governed_observation.max_cpu_percent":"20"}{
  ok,err:=assignProducerResourceSetting(&p,k,v);if !ok||err!=nil{t.Fatal(k,err)}
 }
 if err:=p.ResolveFiveProducerResources();err!=nil{t.Fatal(err)}
 if !p.FiveProducerConfigured()||p.GovernedObservation.MinWorkers!=2||p.GovernedObservation.MaxWorkers!=4||p.GovernedObservation.MaxCPUPercent!=20||p.Governed.MaxWorkers!=0{t.Fatal("observation settings not independent")}
 p.GovernedObservation.MaxWorkers=1
 if p.ResolveFiveProducerResources()==nil{t.Fatal("invalid worker bounds accepted")}
 var b BoundedStorageSettings
 for k,v:=range map[string]string{"storage.producer.governed_observation.rollover_size":"1366m","storage.producer.governed_observation.rollover_multiplier":"3"}{
  ok,err:=assignProducerCapacitySetting(&b.ProducerCapacity,k,v);if !ok||err!=nil{t.Fatal(k,err)}
 }
 n,err:=b.ProducerCapacity.GovernedObservation.Limit()
 if err!=nil||n!=4098<<20||!b.FiveProducerConfigured()||b.ProducerCapacity.Governed.RolloverBytes!=0{t.Fatal("invalid observation allocation",n,err)}
}
func TestFiveProducerWriterIdentityContract(t *testing.T){
 s:=IndependentWriterSettings{Server:"S-1-5-21-1-2-3-1001",Governed:"S-1-5-21-1-2-3-1002",USN:"S-1-5-21-1-2-3-1003",Sender:"S-1-5-21-1-2-3-1004",Security:"S-1-5-21-1-2-3-1005"}
 if s.ValidateFiveProducers()==nil{t.Fatal("missing observation SID accepted")}
 s.GovernedObservation="S-1-5-21-1-2-3-1006"
 if err:=s.ValidateFiveProducers();err!=nil{t.Fatal(err)}
 if s.ValidateForProducers(true)==nil{t.Fatal("four-producer admission ignored observation identity")}
 s.GovernedObservation=s.Governed
 if s.ValidateFiveProducers()==nil{t.Fatal("shared observation SID accepted")}
}
func TestIncompleteFiveProducerRuntimeCannotActivate(t *testing.T){
 for _,key:=range []string{"governed_observation.workers_min = 2","storage.producer.governed_observation.rollover_size = 1366m"}{
  _,err:=ParseDeploymentProposal(strings.NewReader(adaptiveProposalFixture()+"\n"+key+"\n"))
  if err==nil||!strings.Contains(err.Error(),"five-producer activation"){t.Fatalf("partial configuration not explicitly blocked: %s: %v",key,err)}
 }
}

func TestCompleteFiveProducerConfigurationAdmission(t *testing.T){
 base:=adaptiveProposalFixture()+"collector.workers_max = 16\n"
 prior,err:=ParseDeploymentProposal(strings.NewReader(base))
 if err!=nil{t.Fatal(err)}
 root:=prior.Storage.CustodyRoot
 drive:=strings.ToUpper(root[:1])
 settings:="storage.working.rollover_multiplier = 3\n"
 settings+="storage.volume."+drive+".root = "+root+"\nstorage.volume."+drive+".rollover_size = 500m\nstorage.volume."+drive+".min_free = 8g\n"
 seen:=map[string]bool{drive:true}
 for _,g:=range prior.GovernedRoots{
  d:=strings.ToUpper(g[:1])
  if seen[d]{continue}
  seen[d]=true
  settings+="storage.volume."+d+".root = "+d+":\\FI-Bounded-Work\nstorage.volume."+d+".rollover_size = 500m\nstorage.volume."+d+".min_free = 8g\n"
 }
 settings+="sender.pool.path = Z:\\FI-Bounded-Sender\nsender.pool.mode = size\nsender.pool.max_size = 50g\nsender.delivery_workers = 4\n"
 for _,p:=range []string{"collector","governed","usn","security","governed_observation"}{
  settings+="storage.producer."+p+".rollover_size = 500m\nstorage.producer."+p+".rollover_multiplier = 3\n"
 }
 settings+="governed_observation.workers_min = 2\ngoverned_observation.workers_max = 4\ngoverned_observation.max_cpu_percent = 20\nsender.max_cpu_percent = 70\n"
 p,err:=ParseDeploymentProposal(strings.NewReader(base+settings))
 if err!=nil{t.Fatal("complete proposal rejected",err)}
 if !p.ProducerResources.FiveProducerConfigured()||p.ProducerResources.GovernedObservation.MaxCPUPercent!=20||p.ProducerResources.ServiceCPU.Sender!=70{t.Fatal("independent controls lost")}
 layout,err:=p.IndependentProducerLayout()
 if err!=nil||!layout.FiveProducers(){t.Fatal("incorrect five-producer projection",err)}
 installed:=independentStorageFixture()+"\ncollector.workers_max = 16\nstorage.security_writer_sid = S-1-5-21-111-222-333-1005\nstorage.governed_observation_writer_sid = S-1-5-21-111-222-333-1006\n"+settings
 if _,err:=Parse(strings.NewReader(installed));err!=nil{t.Fatal("complete installed contract rejected",err)}
 for _,raw:=range []string{base+settings,installed}{
  var got Config
  var err error
  if raw==installed{got,err=Parse(strings.NewReader(raw+"sender.pool.shared_spillover = true\n"))}else{got,err=ParseDeploymentProposal(strings.NewReader(raw+"sender.pool.shared_spillover = true\n"))}
  if err!=nil||!got.BoundedStorage.SharedSpillover||got.BoundedStorage.PoolMaxSize!=50<<30{t.Fatal("five-producer shared pool selection lost",err)}
 }
 for _,bad:=range []string{
  strings.Replace(installed,"storage.governed_observation_writer_sid = S-1-5-21-111-222-333-1006\n","",1),
  strings.Replace(installed,"333-1006","333-1002",1),
  strings.Replace(installed,"storage.producer.governed_observation.rollover_multiplier = 3\n","",1),
  strings.Replace(installed,"governed_observation.workers_min = 2\n","",1),
 }{if _,err:=Parse(strings.NewReader(bad));err==nil{t.Fatal("incomplete contract accepted")}}
 if _,err:=Parse(strings.NewReader(base+settings));err==nil{t.Fatal("unbound proposal admitted as runtime")}
 if _,err:=ParseDeploymentProposal(strings.NewReader(installed));err==nil{t.Fatal("operator-supplied writer SIDs admitted")}
}
