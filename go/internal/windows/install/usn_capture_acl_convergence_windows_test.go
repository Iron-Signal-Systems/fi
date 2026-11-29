// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package install

import (
    "strings"
    "testing"
)

// FI v1 captures the NTFS volume that hosts its own custody root. Only
// the sealed service SID may mutate this protected subtree.
func TestUSNCaptureACLVerifiedStateConvergesToNoChange(t *testing.T){
    const custody="C:\\ProgramData\\FI\\custody"
    const capture="C:\\ProgramData\\FI\\custody\\volumes"
    const collector="ISS\\gFI-FS22B$"
    report:=Report{
        Config:ConfigState{
            USNMode:"volume-source-v1",CustodyRoot:custody,USNCaptureDir:capture,
        },
        ACLs:[]ACLState{{
            Label:"FI USN capture directory",Path:capture,
            Owner:"BUILTIN\\Administrators",Protected:true,
            Entries:[]ACLEntry{
                {Account:"BUILTIN\\Administrators",Mask:fileReadExecuteMask,Type:"ALLOW"},
                {Account:"NT AUTHORITY\\SYSTEM",Mask:fileReadExecuteMask,Type:"ALLOW"},
                {Account:collector,Mask:fileModifyMask,Type:"ALLOW"},
            },
        }},
    }
    evaluateFirstReleaseNativeCustodyACL(&report,"FI USN capture directory",collector)
    verified,found:=findCheck(report,"FI USN capture directory desired ACL contract")
    if !found||verified.Status!=checkPass{
        t.Fatalf("FI v1 native ACL must report PASS: found=%t check=%+v",found,verified)
    }
    plan:=InstallPlan{}
    planACLs(&plan,report)
    var matches int
    for _,action:=range plan.Actions{
        if action.Authority!="ACL"||!strings.EqualFold(action.Target,capture){continue}
        matches++
        if action.Action!=planActionNoChange{
            t.Fatalf("verified FI original custody ACL still requests mutation: %+v",action)
        }
    }
    if matches!=1{t.Fatalf("expected one capture ACL plan action, got %d",matches)}
}

func TestUSNCaptureACLUnverifiedStateRequiresReconcile(t *testing.T){
    const capture="C:\\ProgramData\\FI\\custody\\volumes"
    report:=Report{Config:ConfigState{
        USNMode:"volume-source-v1",
        CustodyRoot:"C:\\ProgramData\\FI\\custody",
        USNCaptureDir:capture,
    }}
    var plan InstallPlan
    planACLs(&plan,report)
    action,ok:=findPlanActionForTest(plan,"ACL",capture)
    if !ok||action.Action!=planActionReconcile{
        t.Fatalf("unverified native custody ACL must reconcile: %v %+v",ok,action)
    }
}

func TestLegacyModeExcludesUSNCaptureACLContract(t *testing.T){
    const capture="C:\\ProgramData\\FI\\custody\\volumes"
    report:=Report{Config:ConfigState{USNMode:"",USNCaptureDir:capture}}
    var plan InstallPlan
    planACLs(&plan,report)
    if action,found:=findPlanActionForTest(plan,"ACL",capture);found{
        t.Fatalf("non-source mode unexpectedly plans native custody: %+v",action)
    }
}
