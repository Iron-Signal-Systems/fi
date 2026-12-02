// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import "testing"

func TestSecurityGroupMutationIntentStableAcrossADCreation(t *testing.T){
 ids,err:=deriveInstallerIdentities("ISS-FS-22B","ISS",true,true)
 if err!=nil{t.Fatal(err)}
 var before,after InstallPlan
 var report Report
 planLocalGroups(&before,report,ids,nil)
 report.addCheck(checkFail,"FISecurityEngine direct Event Log Readers membership",
  "account=ISS\\gFI-SEC-FS22B$ direct_member=false expected=true error=<nil>")
 planLocalGroups(&after,report,ids,nil)
 target:=ids.Security.Account+" -> Event Log Readers"
 find:=func(p InstallPlan)PlanAction{
  for _,a:=range p.Actions{if a.Authority=="GROUPS"&&a.Target==target{return a}}
  t.Fatal("missing Security group action");return PlanAction{}
 }
 a,b:=find(before),find(after)
 if a.Action!=planActionReconcile||b.Action!=a.Action||a.Detail!=b.Detail{t.Fatalf("approved mutation changed after AD creation: %+v vs %+v",a,b)}
 report=Report{}
 report.addCheck(checkPass,"FISecurityEngine direct Event Log Readers membership","direct_member=true expected=true")
 var already InstallPlan
 planLocalGroups(&already,report,ids,nil)
 if find(already).Action!=planActionNoChange{t.Fatal("observed compliant group still requires mutation")}
}
