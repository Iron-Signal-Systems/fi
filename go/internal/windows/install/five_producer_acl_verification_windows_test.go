// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//go:build windows

package install

import (
 "testing"
 "strings"
 "golang.org/x/sys/windows"
)

func TestFiveProducerCommonRootACLVerification(t *testing.T){
 var base Report
 base.Host.Computer="ISS-FS-22B"
 base.Join.Name="ISS"
 base.Config.Presence=presenceAbsent // avoid unrelated native custody checks
 base.Config.StorageLayout="independent-v1"
 base.Config.ProducerResources.GovernedObservation.MinWorkers=2
 ids,err:=deriveInstallerIdentitiesForInventory(base.Host.Computer,base.Join.Name,true,true,true)
 if err!=nil{t.Fatal(err)}
 obs:=ids.GovernedObservation.Account
 // Construct the exact writer inventory used by reconcileServer2016ACLs.
 entries:=[]ACLEntry{
  {Account:`BUILTIN\Administrators`,Type:"ALLOW",Mask:fileFullControlMask},
  {Account:`NT AUTHORITY\SYSTEM`,Type:"ALLOW",Mask:fileFullControlMask},
 }
 for _,id:=range desiredFIIdentityList(ids){entries=append(entries,ACLEntry{Account:id.Account,Type:"ALLOW",Mask:fileReadExecuteMask})}
 for _,tc:=range []struct{name string; alter func([]ACLEntry)[]ACLEntry; want string}{
  {"exact",func(a []ACLEntry)[]ACLEntry{return a},""},
  {"missing observation",func(a []ACLEntry)[]ACLEntry{return a[:len(a)-1]},obs+" Read/Execute"},
  {"excess observation rights",func(a []ACLEntry)[]ACLEntry{a[len(a)-1].Mask|=windows.FILE_WRITE_DATA;return a},obs+" Read/Execute"},
  {"unexpected reader",func(a []ACLEntry)[]ACLEntry{return append(a,ACLEntry{Account:`ISS\Unexpected$`,Type:"ALLOW",Mask:fileReadExecuteMask})},"unexpected allow principal"},
 }{
  t.Run(tc.name,func(t *testing.T){
   report:=aclVerificationReport(base)
   for _,label:=range []string{"FI config directory","FI program directory"}{
    report.ACLs=append(report.ACLs,ACLState{Label:label,Owner:`BUILTIN\Administrators`,Protected:true,Entries:tc.alter(append([]ACLEntry(nil),entries...))})
   }
   evaluateDesiredACLContractsForAccounts(&report,ids.CollectorSender.Account,ids.CRLRefresher.Account,ids.USNReader.Account,ids.ObjReader.Account)
   for _,label:=range []string{"FI config directory","FI program directory"}{
    check,ok:=findCheck(report,label+" desired ACL contract")
    if !ok{t.Fatal("missing ACL check",label)}
    if tc.want==""{
     if check.Status!=checkPass{t.Fatal(label,check.Detail)}
    }else if check.Status!=checkFail||!strings.Contains(check.Detail,tc.want){t.Fatal(label,check.Detail)}
   }
  })
 }
 for _,id:=range ids.independentTransportTrustReaders(){if id.Account==obs{t.Fatal("observation must not gain transport trust access")}}
}
