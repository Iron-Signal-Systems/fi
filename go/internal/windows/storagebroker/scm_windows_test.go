// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "reflect"
 "testing"

 "golang.org/x/sys/windows"
 "golang.org/x/sys/windows/svc/mgr"
)

func TestBoundedSCMContractEnablesSenderSIDAndAuthorityDependency(t *testing.T){
 prior:=mgr.Config{ServiceType:windows.SERVICE_WIN32_OWN_PROCESS,Dependencies:[]string{"Tcpip"},SidType:windows.SERVICE_SID_TYPE_NONE}
 c,err:=WriterSCMConfig("FISender",prior)
 if err!=nil{t.Fatal(err)}
 if c.SidType!=windows.SERVICE_SID_TYPE_UNRESTRICTED||!reflect.DeepEqual(c.Dependencies,[]string{"Tcpip",AuthorityServiceName}){t.Fatalf("sender config: %+v",c)}
 if len(prior.Dependencies)!=1||prior.SidType!=windows.SERVICE_SID_TYPE_NONE{t.Fatal("prior config mutated")}
 if err:=verifyWriterSCMConfig("FISender",prior);err==nil{t.Fatal("unconfigured sender admitted")}
 if err:=verifyWriterSCMConfig("FISender",c);err!=nil{t.Fatal(err)}
 again,err:=WriterSCMConfig("FISender",c)
 if err!=nil||!reflect.DeepEqual(c,again){t.Fatalf("non-idempotent contract: %v",err)}
 if _,err:=WriterSCMConfig("FICRLRefresher",prior);err==nil{t.Fatal("CRL became a storage writer")}
 for _,deps:=range [][]string{{"FICollector"},{"FISender"},{"+group"},{"Tcpip","TCPIP"}}{
  bad:=prior;bad.Dependencies=deps
  if _,err:=WriterSCMConfig("FISender",bad);err==nil{t.Fatalf("invalid dependency accepted: %v",deps)}
 }
}
func TestVerifyAllStorageSCMContracts(t *testing.T){
 contracts:=map[string]mgr.Config{AuthorityServiceName:{ServiceType:windows.SERVICE_WIN32_OWN_PROCESS,ServiceStartName:"LocalSystem",SidType:windows.SERVICE_SID_TYPE_UNRESTRICTED,StartType:mgr.StartAutomatic}}
 for _,role:=range storageWriterRoles{
  c,err:=WriterSCMConfig(role,mgr.Config{ServiceType:windows.SERVICE_WIN32_OWN_PROCESS})
  if err!=nil{t.Fatal(err)}
  contracts[role]=c
 }
 query:=func(name string)(mgr.Config,error){return contracts[name],nil}
 if err:=verifyStorageSCMContracts(query);err!=nil{t.Fatal(err)}
 for _,role:=range storageWriterRoles{
  prior:=contracts[role];bad:=prior;bad.Dependencies=nil;contracts[role]=bad
  if err:=verifyStorageSCMContracts(query);err==nil{t.Fatalf("missing dependency admitted: %s",role)}
  contracts[role]=prior
 }
 c:=contracts[AuthorityServiceName];c.Dependencies=[]string{"FISender"};contracts[AuthorityServiceName]=c
 if err:=verifyStorageSCMContracts(query);err==nil{t.Fatal("authority dependency cycle admitted")}
}
