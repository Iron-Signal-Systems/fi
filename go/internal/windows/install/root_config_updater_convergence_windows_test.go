// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import (
    "strings"
    "testing"
)

// The live 22B post-Approval-2 report from 2026-11-30 found PID 4832
// executing the dedicated root-config-updater image, while an obsolete
// runtime mapping expected fi-collector.exe. This must converge, not rollback.
func TestFIv1RootConfigUpdaterRunningDedicatedImageConverges(t *testing.T) {
    identities:=DesiredFIIdentities{
        CollectorSender:DesiredFIIdentity{Account:`ISS\\gFI-FS22B$`},
        USNReader:DesiredFIIdentity{Account:`ISS\\gFI-USN-FS22B$`},
        ObjReader:DesiredFIIdentity{Account:`ISS\\gFI-OBJ-FS22B$`},
        CRLRefresher:DesiredFIIdentity{Account:`ISS\\gFI-CRL-FS22B$`},
    }
    const exe=`C:\Program Files\FI\fi-root-config-updater.exe`
    const binary=`"C:\Program Files\FI\fi-root-config-updater.exe" -root-config-updater-service`
    root:=ServiceState{
        Name:"FIRootConfigUpdater",
        Presence:presencePresent,
        Account:"LocalSystem",
        BinaryPath:binary,
        State:"Running",
        ProcessID:4832,
        ProcessPath:exe,
        SIDType:"UNRESTRICTED",
        StartType:"Automatic",
    }
    check:=func(test string,state ServiceState,wantRuntime string) {
        t.Helper()
        var plan InstallPlan
        planServices(&plan,Report{Services:[]ServiceState{state}},identities,nil)
        gotSCM,gotRuntime:="",""
        for _,action:=range plan.Actions {
            if action.Target!="FIRootConfigUpdater"{continue}
            switch action.Authority {
            case "SCM":gotSCM=action.Action
            case "RUNTIME":gotRuntime=action.Action
            }
        }
        if gotSCM!=planActionNoChange||gotRuntime!=wantRuntime {
            t.Fatalf("%s: SCM=%q RUNTIME=%q (want NO CHANGE/%s): %+v",
                test,gotSCM,gotRuntime,wantRuntime,plan.Actions)
        }
    }
    check("actual 22B dedicated runtime image",root,planActionNoChange)
    root.ProcessPath=`C:\Program Files\FI\fi-collector.exe`
    check("wrong root updater runtime image must not converge",root,planActionReconcile)
}

func TestFIv1RuntimeExecutableMatchesExactInstallerSCMContract(t *testing.T){
    identities:=DesiredFIIdentities{
        CollectorSender:DesiredFIIdentity{Account:`ISS\\gFI-FS22B$`},
        USNReader:DesiredFIIdentity{Account:`ISS\\gFI-USN-FS22B$`},
        ObjReader:DesiredFIIdentity{Account:`ISS\\gFI-OBJ-FS22B$`},
        CRLRefresher:DesiredFIIdentity{Account:`ISS\\gFI-CRL-FS22B$`},
    }
    contracts:=approval2Server2016ServiceContracts(identities)
    if len(contracts)!=7{t.Fatalf("expected seven v1 service contracts, got %d",len(contracts))}
    for _,contract:=range contracts{
        expected,ok:=expectedFIServiceExecutablePath(contract.Name)
        if !ok || !sameWindowsExecutablePath(expected,contract.Executable){
            t.Errorf("service %s runtime executable=%q diverges from actual installer SCM executable=%q",contract.Name,expected,contract.Executable)
        }
        binary,err:=fiServiceBinaryPathForExecutable(contract.Name,contract.Executable)
        if err!=nil || !strings.EqualFold(binary,contract.Path){
            t.Errorf("service %s service command=%q differs from installer SCM command=%q, err=%v",
                contract.Name,binary,contract.Path,err)
        }
    }
}
