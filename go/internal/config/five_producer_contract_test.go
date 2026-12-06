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
