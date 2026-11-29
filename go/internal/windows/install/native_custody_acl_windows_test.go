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
