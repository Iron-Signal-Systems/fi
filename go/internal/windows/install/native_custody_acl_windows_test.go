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


func TestFIv1RotatingSpoolAcceptsOnlyOwnerRightsAndReadOnlyAdministrators(t *testing.T) {
    const writer = `ISS\gFI-FS22B$`
    const label = "FI spool directory"
    inherit := uint8(0x03) // OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
    base := ACLState{
        Label:label, Owner:writer, Protected:true,
        Entries:[]ACLEntry{
            {Account:`BUILTIN\Administrators`,Type:"ALLOW",Mask:fileReadExecuteMask,Flags:inherit},
            {Account:`NT AUTHORITY\SYSTEM`,Type:"ALLOW",Mask:fileReadExecuteMask,Flags:inherit},
            {SID:ownerRightsSID,Account:"OWNER RIGHTS",Type:"ALLOW",Mask:fileModifyMask,Flags:inherit},
        },
    }
    passes:=func(value ACLState)bool{
        report:=Report{ACLs:[]ACLState{value}}
        evaluateFirstReleaseRotatingSpoolACL(&report,writer)
        check,ok:=findCheck(report,label+" desired ACL contract")
        return ok&&check.Status==checkPass
    }
    if !passes(base){t.Fatal("safe FI writer-owned rotating spool rejected")}
    negative:=[]struct{name string; mutate func(*ACLState)}{
        {"system full control",func(v *ACLState){v.Entries[1].Mask=fileFullControlMask}},
        {"admin write",func(v *ACLState){v.Entries[0].Mask=fileModifyMask}},
        {"owner ACL administration",func(v *ACLState){v.Entries[2].Mask|=0x00040000}},
        {"owner write owner",func(v *ACLState){v.Entries[2].Mask|=0x00080000}},
        {"owner rights missing",func(v *ACLState){v.Entries=v.Entries[:2]}},
        {"foreign owner",func(v *ACLState){v.Owner=`ISS\SomeOtherService$`}},
        {"inherited ACE",func(v *ACLState){v.Entries[2].Inherited=true}},
        {"no OICI",func(v *ACLState){v.Entries[2].Flags=0}},
        {"unprotected",func(v *ACLState){v.Protected=false}},
        {"foreign principal",func(v *ACLState){
            v.Entries=append(v.Entries,ACLEntry{Account:"Everyone",Type:"ALLOW",Mask:fileReadExecuteMask,Flags:inherit})
        }},
        {"explicit writer grant",func(v *ACLState){
            v.Entries=append(v.Entries,ACLEntry{Account:writer,Type:"ALLOW",Mask:fileModifyMask,Flags:inherit})
        }},
    }
    for _,test:=range negative{
        t.Run(test.name,func(t *testing.T){
            value:=base
            value.Entries=append([]ACLEntry(nil),base.Entries...)
            test.mutate(&value)
            if passes(value){t.Fatal("unsafe rotating-spool ACL passed v1 verification")}
        })
    }
    // The original administrative-owner form must remain valid before
    // the first sender rollover; v1 does not force a needless ACL migration.
    original:=base
    original.Owner=`BUILTIN\Administrators`
    original.Entries=[]ACLEntry{
        {Account:`BUILTIN\Administrators`,Type:"ALLOW",Mask:fileReadExecuteMask},
        {Account:`NT AUTHORITY\SYSTEM`,Type:"ALLOW",Mask:fileReadExecuteMask},
        {Account:writer,Type:"ALLOW",Mask:fileModifyMask},
    }
    if !passes(original){t.Fatal("installer-created native v1 spool rejected")}
}
