// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/adaptivework"
 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

func TestBoundedBaselineDriveRequiresNativeIdentity(t *testing.T){
 guids:=map[string]string{"C":"native-c","G":"native-g"}
 if got,err:=boundedBaselineDrive(guids,`g:\FI-Test`,"NATIVE-G");err!=nil||got!="G"{t.Fatalf("route %s: %v",got,err)}
 for _,bad:=range []struct{path,guid string}{
  {`C:\FI-Test`,"native-g"},{`Z:\FI-Test`,"native-g"},{`G:relative`,"native-g"},{`G:\FI-Test`,""},{`\\host\share`,"native-g"},
 }{if _,err:=boundedBaselineDrive(guids,bad.path,bad.guid);err==nil{t.Fatalf("unsafe route admitted: %v",bad)}}
}

func TestGovernedObservationServiceResourceIsolation(t *testing.T){
 var base config.Config
 baseline:=adaptivework.DefaultSettings()
 baseline.MaxCPUPercent=50
 base.ProducerResources.Governed=baseline
 if governedObservationOwner(base,ficustody.GovernedObservationProducer){t.Fatal("unconfigured observation owner admitted")}
 if !governedObservationOwner(base,ficustody.GovernedProducer){t.Fatal("staged original owner missing")}
 observation:=baseline
 observation.MaxCPUPercent=20
 observation.MinWorkers=2
 observation.MaxWorkers=2
 base.ProducerResources.GovernedObservation=observation
 if governedObservationOwner(base,ficustody.GovernedProducer)||governedObservationOwner(base,ficustody.GovernedObservationProducer){t.Fatal("partial fifth contract permitted an owner")}
 if _,err:=boundedEvaluationResources(base,ficustody.GovernedObservationProducer);err==nil{t.Fatal("partial capacity admitted")}
 base.BoundedStorage.ProducerCapacity.GovernedObservation=ficustody.ProducerCapacityPolicy{RolloverBytes:1366<<20,WorkingMultiplier:3}
 if governedObservationOwner(base,ficustody.GovernedProducer)||!governedObservationOwner(base,ficustody.GovernedObservationProducer){t.Fatal("observation ownership not separated")}
 got,err:=boundedEvaluationResources(base,ficustody.GovernedObservationProducer)
 if err!=nil||got!=observation{t.Fatal("observation inherited baseline settings",got,err)}
 got,err=boundedEvaluationResources(base,ficustody.GovernedProducer)
 if err!=nil||got!=baseline{t.Fatal("baseline resource settings changed",got,err)}
}
