// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import (
 "fmt"
 "testing"
)

func TestIndependentFIIdentityDerivationAndBinding(t *testing.T){
 i,err:=DeriveIndependentFIIdentities("ISS-FS-22B","ISS")
 if err!=nil{t.Fatal(err)}
 want:=[]string{"gFI-FS22B$","gFI-GOV-FS22B$","gFI-SRC-FS22B$","gFI-SND-FS22B$","gFI-USN-FS22B$","gFI-OBJ-FS22B$","gFI-CRL-FS22B$"}
 for n,id:=range i.List(){if id.SAMAccountName!=want[n]{t.Fatalf("identity %d = %s",n,id.SAMAccountName)}}
 index:=0
 bound,err:=BindIndependentFIIdentitySIDs(i,func(DesiredFIIdentity)(string,error){
  index++;return fmt.Sprintf("S-1-5-21-111111111-222222222-333333333-%d",1000+index),nil
 })
 if err!=nil{t.Fatal(err)}
 if bound.Writers().Server==bound.Writers().Sender||bound.Writers().USN==bound.USNReader.SID{t.Fatal("distinct account boundaries lost")}
 if _,err:=BindIndependentFIIdentitySIDs(i,func(DesiredFIIdentity)(string,error){return bound.Server.SID,nil});err==nil{t.Fatal("duplicate SID accepted")}
 if _,err:=DeriveIndependentFIIdentities("ISS-ABCDEFGHIJKLMNOPQRSTUVWXYZ","ISS");err==nil{t.Fatal("unsafe truncated role account accepted")}
}

func TestFiveProducerFIIdentityDerivationAndBinding(t *testing.T){
 i,err:=DeriveFiveProducerFIIdentities("ISS-FS-22B","ISS")
 if err!=nil{t.Fatal(err)}
 if len(i.List())!=9||i.GovernedObservation.Account!=`ISS\gFI-OBS-FS22B$`||i.GovernedObservation.Role!="FIGovernedObservationEngine"{t.Fatalf("wrong observation account: %+v",i.GovernedObservation)}
 index:=0
 bound,err:=BindIndependentFIIdentitySIDs(i,func(DesiredFIIdentity)(string,error){index++;return fmt.Sprintf("S-1-5-21-111111111-222222222-333333333-%d",1000+index),nil})
 if err!=nil{t.Fatal(err)}
 if bound.Writers().GovernedObservation==""||bound.Writers().GovernedObservation==bound.Writers().Governed{t.Fatal("observation SID not independently bound")}
 index=0
 if _,err:=BindIndependentFIIdentitySIDs(i,func(role DesiredFIIdentity)(string,error){
  index++
  if role.Role=="FIGovernedObservationEngine"{return bound.Governed.SID,nil}
  return fmt.Sprintf("S-1-5-21-111111111-222222222-333333333-%d",1000+index),nil
 });err==nil{t.Fatal("duplicate observation SID accepted")}
 i.GovernedObservation.Account=""
 if _,err:=BindIndependentFIIdentitySIDs(i,func(DesiredFIIdentity)(string,error){return "",nil});err==nil{t.Fatal("partial observation identity accepted")}
}
