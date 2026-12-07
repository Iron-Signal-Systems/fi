// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package install

import (
    "testing"
    "golang.org/x/sys/windows/svc"
    "golang.org/x/sys/windows/svc/mgr"
)

func TestApproval2ServiceStabilityRequiredForServiceAffectingMutations(
	t *testing.T,
) {
	t.Parallel()

	for _, test := range []struct {
		authority string
		target    string
	}{
		{
			authority: "PACKAGE",
			target:    "installed FI executables",
		},
		{
			authority: "SCM",
			target:    "FISender",
		},
		{
			authority: "RUNTIME",
			target:    "FICollector",
		},
	} {
		plan := InstallPlan{
			Actions: []PlanAction{
				{
					Action:    planActionReconcile,
					Authority: test.authority,
					Target:    test.target,
				},
			},
		}

		if !approval2ServiceStabilityRequired(
			plan,
		) {
			t.Fatalf(
				"authority=%s target=%s did not require service stability",
				test.authority,
				test.target,
			)
		}
	}
}

func TestApproval2ServiceStabilityNotRequiredForNonServiceMutation(
	t *testing.T,
) {
	t.Parallel()

	plan := InstallPlan{
		Actions: []PlanAction{
			{
				Action:    planActionReconcile,
				Authority: "ACL",
				Target:    `C:\ProgramData\FI\state`,
			},
		},
	}

	if approval2ServiceStabilityRequired(
		plan,
	) {
		t.Fatal(
			"ACL-only reconciliation must not incur the service stability window",
		)
	}
}

func TestApproval2ServiceStabilityIgnoresNoChangeServiceActions(
	t *testing.T,
) {
	t.Parallel()

	plan := InstallPlan{
		Actions: []PlanAction{
			{
				Action:    planActionNoChange,
				Authority: "RUNTIME",
				Target:    "FISender",
			},
		},
	}

	if approval2ServiceStabilityRequired(
		plan,
	) {
		t.Fatal(
			"NO CHANGE runtime action must not incur the service stability window",
		)
	}
}

func TestWaitForFIServiceStabilityRejectsNonPositiveWindow(
	t *testing.T,
) {
	t.Parallel()

	if err := waitForFIServiceStability(0); err == nil {
		t.Fatal("zero service stability window unexpectedly accepted")
	}
}

func TestApproval2ServicesMustNotClaimManualStartupIsAcceptable(t *testing.T){
    for _,tc:=range []struct{name string;state svc.State;start uint32;allow bool}{
        {"FICollector",svc.Stopped,mgr.StartManual,false},
        {"FISender",svc.Stopped,mgr.StartManual,false},
        {"FICollector",svc.Stopped,mgr.StartAutomatic,false},
        {"FIUSNReader",svc.Stopped,mgr.StartManual,false},
        {"FIObjReader",svc.Stopped,mgr.StartManual,false},
        {"FICRLRefresher",svc.Stopped,mgr.StartManual,false},
        {"FICollector",svc.Running,mgr.StartManual,false},
        {"FICollector",svc.Stopped,mgr.StartDisabled,false},
    }{
        if got:=approval2ManualStagingPermitted(tc.name,tc.state,tc.start);got!=tc.allow{
            t.Fatalf("staged first-run service contract name=%s state=%d start=%d got=%t want=%t",
                tc.name,tc.state,tc.start,got,tc.allow)
        }
    }
}


func TestFinalFIServiceRuntimeRequiresExactServiceInventory(t *testing.T) {
 for _,mode:=range []struct{independent,four bool}{{false,false},{true,false},{true,true}}{
  want:=map[string]bool{"FICollector":true,"FIGovernedRootCollector":true,"FISender":true,"FIObjReader":true,"FIUSNReader":true,"FICRLRefresher":true,"FIRootConfigUpdater":true}
  if mode.independent{want["FIUSNEngine"]=true}
  if mode.four{want["FISecurityEngine"]=true}
  for _,name:=range requiredFIServiceStabilityOrder(mode.independent,mode.four){
   if !want[name]{t.Fatalf("mode=%+v: unexpected or duplicate required service %s",mode,name)}
   if finalFIServiceImage[name]==""{t.Fatalf("missing required executable for %s",name)}
   delete(want,name)
  }
  if len(want)!=0{t.Fatalf("mode=%+v: omitted services %v",mode,want)}
 }
 bounded:=requiredConfiguredFIServiceStabilityOrder(true,true,true)
 if len(bounded)!=10||bounded[0]!=boundedAuthorityName{t.Fatal("bounded final service inventory missing authority")}
 seen:=map[string]bool{}
 for _,name:=range bounded{if seen[name]||finalFIServiceImage[name]==""{t.Fatal("duplicate or unknown bounded service",name)};seen[name]=true}
 if len(finalFIServiceImage)!=11||finalFIServiceImage[boundedAuthorityName]!=finalFIServiceImage["FICollector"]{t.Fatal("unexpected final service image contract")}
 five:=requiredConfiguredFIServiceStabilityOrder(true,true,true,true)
 if len(five)!=11||five[0]!=boundedAuthorityName{t.Fatal("five-producer service inventory incomplete")}
 fiveSeen:=map[string]bool{}
 for _,name:=range five{
  if fiveSeen[name]||finalFIServiceImage[name]==""{t.Fatal("duplicate or unknown five-producer service",name)}
  fiveSeen[name]=true
 }
 for _,name:=range bounded{if !fiveSeen[name]{t.Fatal("five-producer inventory dropped service",name)}}
 if !fiveSeen["FIGovernedObservationEngine"]||finalFIServiceImage["FIGovernedObservationEngine"]!=`C:\Program Files\FI\fi-governed-observation-engine.exe`{t.Fatal("dedicated observation executable missing")}
 if finalFIServiceImage["FIUSNEngine"]!=finalFIServiceImage["FICollector"]||finalFIServiceImage["FISecurityEngine"]!=finalFIServiceImage["FICollector"]{
  t.Fatal("source service must use the reviewed collector executable dispatch")
 }
}

func TestFinalFIServiceRuntimeRejectsOfflineAndWrongPIDOrImage(t *testing.T) {
    const name = "FICollector"
    const image = `C:\Program Files\FI\fi-collector.exe`
    running := svc.Status{State:svc.Running,ProcessId:713}
    automatic := mgr.Config{StartType:mgr.StartAutomatic}
    if err:=validateFinalFIServiceRuntimeSample(name,running,automatic,image,0);err!=nil{
        t.Fatalf("valid running auto service rejected: %v",err)
    }
    for _,tc:=range []struct{
        name string
        status svc.Status
        config mgr.Config
        image string
        previous uint32
    }{
        {"stopped despite auto",svc.Status{State:svc.Stopped},automatic,image,0},
        {"stop pending",svc.Status{State:svc.StopPending,ProcessId:713},automatic,image,0},
        {"running without PID",svc.Status{State:svc.Running},automatic,image,0},
        {"manual startup",running,mgr.Config{StartType:mgr.StartManual},image,0},
        {"disabled startup",running,mgr.Config{StartType:mgr.StartDisabled},image,0},
        {"untrusted executable",running,automatic,`C:\Temp\fi-collector.exe`,0},
        {"restart during final verification",running,automatic,image,112},
    }{
        t.Run(tc.name,func(t *testing.T){
            if err:=validateFinalFIServiceRuntimeSample(name,tc.status,tc.config,tc.image,tc.previous);err==nil{
                t.Fatalf("wrong runtime accepted: %+v %+v %q priorPID=%d",tc.status,tc.config,tc.image,tc.previous)
            }
        })
    }
}

func TestFinalFIServiceRuntimeRejectsUnknownServiceIdentity(t *testing.T) {
    err:=validateFinalFIServiceRuntimeSample("AnotherService",
        svc.Status{State:svc.Running,ProcessId:123},mgr.Config{StartType:mgr.StartAutomatic},
        `C:\Program Files\FI\fi-collector.exe`,0)
    if err==nil{t.Fatal("unknown service identity accepted")}
}
