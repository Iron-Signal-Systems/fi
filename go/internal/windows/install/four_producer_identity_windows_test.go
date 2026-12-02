// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package install

import(
 "fmt"
 "testing"
)

func TestFourProducerInstallerIdentityAndSCMInventory(t *testing.T){
 i,err:=DeriveIndependentFIIdentities("ISS-FS-22B","ISS",true)
 if err!=nil{t.Fatal(err)}
 if len(i.List())!=8||i.Security.SAMAccountName!="gFI-SEC-FS22B$"{t.Fatal("Security identity absent")}
 n:=0
 i,err=BindIndependentFIIdentitySIDs(i,func(DesiredFIIdentity)(string,error){
  n++
  return fmt.Sprintf("S-1-5-21-111-222-333-%d",1000+n),nil
 })
 if err!=nil{t.Fatal(err)}
 if i.Writers().Security==""||i.Writers().Security==i.Writers().USN{t.Fatal("Security SID not independently bound")}
 ids,err:=deriveInstallerIdentities("ISS-FS-22B","ISS",true,true)
 if err!=nil{t.Fatal(err)}
 if len(desiredFIIdentityList(ids))!=8||len(approval2Server2016ServiceContracts(ids))!=9{t.Fatal("incomplete installer inventory")}
 for _,c:=range approval2Server2016ServiceContracts(ids){
  if c.Name=="FISecurityEngine"{
   if c.Account!=ids.Security.Account||len(c.Args)!=1||c.Args[0]!="-security-engine-service"{t.Fatal("incorrect Security service contract")}
   if !independentRoleGroupMembership(ids.Security,"Event Log Readers")||
    independentRoleGroupMembership(ids.Security,"Administrators")||
    independentRoleGroupMembership(ids.Security,"Backup Operators"){t.Fatal("Security membership exceeds reviewed contract")}
   return
  }
 }
 t.Fatal("Security service contract missing")
}
