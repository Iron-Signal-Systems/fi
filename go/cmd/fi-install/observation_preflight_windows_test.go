// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
 "testing"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/install"
)

func TestPlanOnlyCoversExactObservationRollbackReconciliation(t *testing.T){
 const account=`ISS\gFI-OBS-FS22B$`
 var plan install.InstallPlan
 plan.Identities.GovernedObservation.Account=account
 plan.Actions=[]install.PlanAction{
  {Action:"RECONCILE",Authority:"RIGHTS",Target:account},
  {Action:"RECONCILE",Authority:"GROUPS",Target:account+" -> Performance Monitor Users"},
 }
 report:=install.Report{Checks:[]install.Check{
  {Name:"FIGovernedObservationEngine direct account rights",Status:"FAIL",Detail:"account="+account+" rights=[]"},
  {Name:"FIGovernedObservationEngine direct Performance Monitor Users membership",Status:"FAIL",Detail:"account="+account+" direct_member=false expected=true error=<nil>"},
 }}
 if !planOnlyDiscoveryFailuresCovered(report,plan){t.Fatal("exact planned rollback repair must be covered")}
 for i:=range plan.Actions{
  copyPlan:=plan
  copyPlan.Actions=append([]install.PlanAction(nil),plan.Actions...)
  copyPlan.Actions[i].Action="NO CHANGE"
  if planOnlyDiscoveryFailuresCovered(report,copyPlan){t.Fatal("missing exact repair action accepted",i)}
 }
 for i:=range report.Checks{
  copyReport:=report
  copyReport.Checks=append([]install.Check(nil),report.Checks...)
  copyReport.Checks[i].Detail="unknown discovery state"
  if planOnlyDiscoveryFailuresCovered(copyReport,plan){t.Fatal("unknown security state accepted",i)}
 }
}
