// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package install

import (
 "testing"
 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "golang.org/x/sys/windows"
)

func TestPlanServicesSeparatesConfigurationFromStoppedRuntime(
	t *testing.T,
) {
	t.Parallel()

	identities := DesiredFIIdentities{
		CollectorSender: DesiredFIIdentity{
			Account: `ISS\gFI-FS01$`,
		},
		USNReader: DesiredFIIdentity{
			Account: `ISS\gFI-USN-FS01$`,
		},
		ObjReader: DesiredFIIdentity{
			Account: `ISS\gFI-OBJ-FS01$`,
		},
	}
	report := Report{
		Services: []ServiceState{
			{
				Account:        `ISS\gFI-FS01$`,
				BinaryPath:     `"C:\Program Files\FI\fi-collector.exe" -service`,
				ManagedAccount: "true",
				Name:           "FICollector",
				SIDType:        "UNRESTRICTED",
				StartType:      "Automatic",
				State:          "Stopped",
			},
		},
	}
	plan := InstallPlan{}

	planServices(
		&plan,
		report,
		identities,
		nil,
	)

	var collectorSCM string
	var collectorRuntime string
	for _, action := range plan.Actions {
		if action.Target != "FICollector" {
			continue
		}
		switch action.Authority {
		case "SCM":
			collectorSCM = action.Action
		case "RUNTIME":
			collectorRuntime = action.Action
		}
	}

	if collectorSCM != planActionNoChange {
		t.Fatalf(
			"FICollector SCM action=%q want=%q",
			collectorSCM,
			planActionNoChange,
		)
	}
	if collectorRuntime != planActionReconcile {
		t.Fatalf(
			"FICollector runtime action=%q want=%q",
			collectorRuntime,
			planActionReconcile,
		)
	}
}

func TestBoundedFreshServicePlanConvergesForEntireRunningInventory(t *testing.T) {
 var ids DesiredFIIdentities
 ids.Independent=true
 ids.CollectorSender.Account="ISS\\collector$"
 ids.Governed.Account="ISS\\governed$"
 ids.Source.Account="ISS\\source$"
 ids.Security.Account="ISS\\security$"
 ids.Sender.Account="ISS\\sender$"
 ids.USNReader.Account="ISS\\reader$"
 ids.ObjReader.Account="ISS\\object$"
 ids.CRLRefresher.Account="ISS\\crl$"
 contracts,err:=approval2ConfiguredServiceContracts(ids,true,false)
 if err!=nil{t.Fatal(err)}
 var report Report
 report.Config.BoundedStorage=config.BoundedStorageSettings{WorkingMultiplier:3}
 for i,c:=range contracts{
  sidType:="NONE"
  if c.SIDType==windows.SERVICE_SID_TYPE_UNRESTRICTED{sidType="UNRESTRICTED"}
  report.Services=append(report.Services,ServiceState{
   Name:c.Name,Account:c.Account,BinaryPath:c.Path,ManagedAccount:"true",
   Presence:presencePresent,ProcessID:uint32(1000+i),ProcessPath:c.Executable,
   SIDType:sidType,StartType:"Automatic",State:"Running",Dependencies:c.Dependencies,
  })
 }
 var plan InstallPlan
 planServices(&plan,report,ids,nil)
 if len(plan.Actions)!=2*len(contracts){t.Fatalf("unexpected plan actions: %+v",plan.Actions)}
 for _,a:=range plan.Actions{if a.Action!=planActionNoChange{t.Fatalf("fully converged service rejected: %+v",a)}}
 for i:=range report.Services{
  if report.Services[i].Name==boundedAuthorityName{report.Services[i].ProcessPath=`C:\Temp\fi-collector.exe`}
 }
 plan=InstallPlan{}
 planServices(&plan,report,ids,nil)
 for _,a:=range plan.Actions{
  if a.Authority=="RUNTIME"&&a.Target==boundedAuthorityName{
   if a.Action!=planActionReconcile{t.Fatalf("incorrect authority image not rejected: %+v",a)}
   return
  }
 }
 t.Fatal("missing authority runtime action")
}
