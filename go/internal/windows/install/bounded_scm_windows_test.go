// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import(
 "testing"
 "golang.org/x/sys/windows"
)
func TestBoundedSCMContractsPreserveIndependentWriters(t *testing.T){
 var ids DesiredFIIdentities
 ids.Independent=true
 ids.Security.Account="domain\\security$"
 cs,err:=approval2ConfiguredServiceContracts(ids,true,true)
 if err!=nil||len(cs)!=10||cs[0].Name!=boundedAuthorityName{t.Fatal("bounded service inventory",err)}
 seen:=0
 for _,c:=range cs{
  if boundedWriterService(c.Name){
   seen++
   if c.SIDType!=windows.SERVICE_SID_TYPE_UNRESTRICTED||!sameSCMDependencies(c.Dependencies,[]string{boundedAuthorityName}){t.Fatal("incorrect writer SCM dependency",c.Name)}
  }else if len(c.Dependencies)!=0{t.Fatal("unexpected nonwriter dependency",c.Name)}
  if c.Name=="FICRLRefresher"&&c.SIDType!=windows.SERVICE_SID_TYPE_UNRESTRICTED{t.Fatal("CRL SID regressed")}
 }
 if seen!=5{t.Fatal("missing writer")}
 legacy,err:=approval2ConfiguredServiceContracts(ids,false,false)
 if err!=nil||len(legacy)!=9{t.Fatal("legacy SCM changed",err)}
 for _,c:=range legacy{if len(c.Dependencies)!=0||c.Name==boundedAuthorityName{t.Fatal("bounded dependency leaked")}}
 ids.Security.Account=""
 if _,err:=approval2ConfiguredServiceContracts(ids,true,false);err==nil{t.Fatal("incomplete writer inventory accepted")}
}

// Every service registered by the bounded installer must also be known to
// rediscovery, controlled restart and final process-image verification.
func TestBoundedSCMRuntimeImageContractsAgree(t *testing.T) {
 var ids DesiredFIIdentities
 ids.Independent = true
 ids.Security.Account = "domain\\security$"
 contracts, err := approval2ConfiguredServiceContracts(ids, true, true)
 if err != nil { t.Fatal(err) }
 if len(contracts) != 10 { t.Fatalf("expected ten contracts, got %d",len(contracts)) }
 for _, c := range contracts {
  image, ok := expectedFIServiceExecutablePath(c.Name)
  if !ok || image != c.Executable || finalFIServiceImage[c.Name] != image {
   t.Fatalf("%s: inconsistent executable contract: SCM=%q rediscovery=%q final=%q", c.Name,c.Executable,image,finalFIServiceImage[c.Name])
  }
  command, err := fiServiceBinaryPathForExecutable(c.Name,image)
  if err != nil || command != c.Path { t.Fatalf("%s: inconsistent command: got %q want %q: %v",c.Name,command,c.Path,err) }
 }
 if _,ok:=expectedFIServiceExecutablePath("FIUnknown");ok{t.Fatal("unknown service accepted")}
 if _,err:=fiServiceBinaryPathForExecutable("FIUnknown",contracts[0].Executable);err==nil{t.Fatal("unknown dispatch accepted")}
}

func TestFiveProducerInstallerSCMIdentityInventory(t *testing.T){
 ids,err:=deriveInstallerIdentitiesForInventory("ISS-FS-22B","ISS",true,true,true)
 if err!=nil{t.Fatal(err)}
 if len(desiredFIIdentityList(ids))!=9||len(ids.additionalIndependentIdentities())!=5{t.Fatal("observation identity omitted")}
 contracts,err:=approval2ConfiguredServiceContracts(ids,true,true)
 if err!=nil||len(contracts)!=11{t.Fatal("five producer service inventory",err)}
 writers,observations:=0,0
 for _,c:=range contracts{
  if boundedWriterService(c.Name){
   writers++
   if !sameSCMDependencies(c.Dependencies,[]string{boundedAuthorityName})||c.SIDType!=windows.SERVICE_SID_TYPE_UNRESTRICTED{t.Fatal(c.Name)}
  }
  if c.Name=="FIGovernedObservationEngine"{
   observations++
   if c.Account!=ids.GovernedObservation.Account||c.Account==ids.Governed.Account||c.Executable!=finalFIServiceImage[c.Name]{t.Fatal("wrong observation service contract")}
  }
 }
 if writers!=6||observations!=1{t.Fatal("wrong writer inventory")}
 if len(requiredConfiguredFIServiceStabilityOrder(true,true,true,true))!=11{t.Fatal("observation omitted from acceptance")}
 if _,err:=approval2ConfiguredServiceContracts(ids,false,true);err==nil{t.Fatal("unbounded observation admitted")}
 if independentRoleGroupMembership(ids.GovernedObservation,"Administrators")||independentRoleGroupMembership(ids.GovernedObservation,"Backup Operators"){t.Fatal("unnecessary privilege")}
}
