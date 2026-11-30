// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import(
    "strings"
    "testing"
)

func TestFIv1NativeCustodyACLExcludesAdministrativeMutation(t *testing.T){
    const label=nativeCustodyRootACLLabel
    const writer=`ISS\gFICollector$`
    base:=ACLState{
        Label:label,Owner:`BUILTIN\Administrators`,Protected:true,
        Entries:[]ACLEntry{
            {Account:`BUILTIN\Administrators`,Type:"ALLOW",Mask:fileReadExecuteMask},
            {Account:`NT AUTHORITY\SYSTEM`,Type:"ALLOW",Mask:fileReadExecuteMask},
            {Account:writer,Type:"ALLOW",Mask:fileModifyMask},
        },
    }
    check:=func(v ACLState)bool{
        report:=Report{ACLs:[]ACLState{v}}
        evaluateFirstReleaseNativeCustodyACL(&report,label,writer)
        entry,ok:=findCheck(report,label+" desired ACL contract")
        return ok&&entry.Status==checkPass
    }
    if !check(base){t.Fatal("exclusive FI v1 protected writer root refused")}
    for _,tc:=range []struct{name string;edit func(*ACLState)}{
        {"administrators can modify",func(v *ACLState){v.Entries[0].Mask=fileFullControlMask}},
        {"SYSTEM can modify",func(v *ACLState){v.Entries[1].Mask=fileFullControlMask}},
        {"writer can edit DACL",func(v *ACLState){v.Entries[2].Mask|=0x00040000}},
        {"untrusted user",func(v *ACLState){v.Entries=append(v.Entries,ACLEntry{Account:"Everyone",Type:"ALLOW",Mask:fileReadExecuteMask})}},
        {"inherited entry",func(v *ACLState){v.Entries[2].Inherited=true}},
        {"unprotected DACL",func(v *ACLState){v.Protected=false}},
    }{
        t.Run(tc.name,func(t *testing.T){
            got:=base
            got.Entries=append([]ACLEntry(nil),base.Entries...)
            tc.edit(&got)
            if check(got){t.Fatal("FI source would hide non-FI-owned administrator/system writes")}
        })
    }
    sddl:=desiredFirstReleaseNativeCustodySDDL("S-1-5-21-100-200-300-400")
    if !strings.Contains(sddl,"O:BAD:P")||strings.Contains(sddl,";FA;;;BA")||
        strings.Contains(sddl,";FA;;;SY")||!strings.Contains(sddl,"S-1-5-21-100-200-300-400"){
        t.Fatalf("FI v1 native DACL did not constrain administrative writers: %s",sddl)
    }
}


func TestFIv1CustodySharedPhysicalDirectoryRetainsIndependentRootContract(t *testing.T) {
	const root = `C:\ProgramData\FI\custody`
	const stage = `C:\ProgramData\FI\custody\stage`
	const writer = `ISS\gFICollector$`
	newNative := func(label, path string) ACLState {
		return ACLState{
			Label: label, Path: path, Owner: `BUILTIN\Administrators`,
			Protected: true,
			Entries: []ACLEntry{
				{Account: `BUILTIN\Administrators`, Type: "ALLOW", Mask: fileReadExecuteMask},
				{Account: `NT AUTHORITY\SYSTEM`, Type: "ALLOW", Mask: fileReadExecuteMask},
				{Account: writer, Type: "ALLOW", Mask: fileModifyMask},
			},
		}
	}
	report := Report{
		Config: ConfigState{
			USNMode: "volume-source-v1",
			CustodyRoot: root,
			SpoolDir: `C:\ProgramData\FI\custody\spool`,
			StageDir: stage,
		},
		ACLs: []ACLState{
			newNative(spoolParentDirectoryACLLabel, root),
			newNative("FI stage directory", stage),
		},
	}
	// Physical path deduplication originally skipped this second semantic
	// label, so the first-release custody root always failed validation.
	retainDiscoveredACLLabelForSamePath(&report, aclTarget{
		Label: nativeCustodyRootACLLabel, Path: root,
	})
	if state, ok := aclByLabel(&report, nativeCustodyRootACLLabel); !ok ||
		state.Path != root {
		t.Fatal("physical deduplication discarded FI v1 native custody root")
	}
	retainDiscoveredACLLabelForSamePath(&report, aclTarget{
		Label: "unrelated path", Path: `C:\ProgramData\FI\unrelated`,
	})
	if _, ok := aclByLabel(&report, "unrelated path"); ok {
		t.Fatal("ACL semantic alias crossed physical path boundaries")
	}

	evaluateFirstReleaseNativeCustodyACL(&report, nativeCustodyRootACLLabel, writer)
	evaluateFirstReleaseNativeCustodyACL(&report, spoolParentDirectoryACLLabel, writer)
	evaluateFirstReleaseNativeCustodyACL(&report, "FI stage directory", writer)
	plan := &InstallPlan{}
	planACLs(plan, report)
	var stageActions, rootActions int
	for _, action := range plan.Actions {
		if action.Authority != "ACL" { continue }
		if strings.EqualFold(action.Target, stage) {
			stageActions++
			if action.Action != planActionNoChange {
				t.Fatalf("FI v1 protected stage ACL was rejected by obsolete administrative-FullControl contract: %+v", action)
			}
		}
		if strings.EqualFold(action.Target, root) {
			rootActions++
			if action.Action != planActionNoChange {
				t.Fatalf("FI v1 native custody root did not converge: %+v", action)
			}
		}
	}
	if stageActions != 1 || rootActions == 0 {
		t.Fatalf("native custody semantic ACL plans missing or duplicated: stage=%d root=%d", stageActions, rootActions)
	}

	// If the stage native ACL is missing it must still be planned for
	// reconciliation: removing the obsolete stage-shape gate isn't permission
	// to skip protection of this captured-volume writer directory.
	missing := Report{Config: report.Config}
	evaluateFirstReleaseNativeCustodyACL(&missing, "FI stage directory", writer)
	negative := &InstallPlan{}
	planACLs(negative, missing)
	var stageReconcile int
	for _, action := range negative.Actions {
		if action.Authority == "ACL" && strings.EqualFold(action.Target, stage) {
			if action.Action != planActionReconcile ||
				!strings.Contains(action.Detail, "FI protected native custody DACL not discovered") {
				t.Fatalf("FI v1 stage missing native DACL did not fail closed: %+v", action)
			}
			stageReconcile++
		}
	}
	if stageReconcile != 1 {
		t.Fatalf("missing FI v1 stage native ACL needs exactly one reconciliation, got %d", stageReconcile)
	}
}
