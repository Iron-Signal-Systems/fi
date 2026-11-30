// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import (
    "fmt"
    "strings"

    "golang.org/x/sys/windows"
)

const nativeCustodyRootACLLabel="FI first-release native custody root directory"

const nativeCustodyMutationMask uint32=
    0x00000002|0x00000004|0x00000010|0x00000040|0x00000100|
    0x00010000|0x00040000|0x00080000|0x40000000|0x10000000

// FI's protected writer subtree is on the CAPTURED NTFS volume.
// It cannot use the normal FI administrative-FullControl ACL contract:
// a separate principal with mutation rights could create records that the
// source classifier would falsely suppress as FI-generated activity.
// This is a reviewed native first-release contract, not a legacy upgrade.
func desiredFirstReleaseNativeCustodySDDL(writerSID string)string{
    return fmt.Sprintf(
        "O:BAD:P(A;OICI;0x%08X;;;BA)(A;OICI;0x%08X;;;SY)(A;OICI;0x%08X;;;%s)",
        fileReadExecuteMask,fileReadExecuteMask,fileModifyMask,writerSID,
    )
}

func evaluateFirstReleaseNativeCustodyACL(report *Report,label,writer string){
    state,ok:=aclByLabel(report,label)
    fail:=func(reason string){report.addCheck(checkFail,label+" desired ACL contract",reason)}
    if !ok{fail("FI protected native custody DACL not discovered");return}
    if !state.Protected||!isAdministrativeOwner(state.Owner){
        fail("FI native custody requires protected DACL and SYSTEM/Administrators ownership")
        return
    }
    if strings.TrimSpace(writer)==""{
        fail("FI native custody requires the sealed FICollector/FISender writer identity")
        return
    }
    writerGranted,adminRead,systemRead:=false,false,false
    for _,entry:=range state.Entries{
        if entry.Inherited||entry.Type!="ALLOW"{
            fail("FI native protected writer DACL includes inherited or non-allow ACE")
            return
        }
        switch {
        case accountMatches(entry,writer):
            if entry.Mask&fileModifyMask!=fileModifyMask||
                entry.Mask&uint32(windows.WRITE_DAC|windows.WRITE_OWNER)!=0{
                fail("FI native service writer lacks Modify or has ACL-admin authority")
                return
            }
            writerGranted=true
        case accountMatches(entry,`BUILTIN\Administrators`):
            if entry.Mask&fileReadExecuteMask!=fileReadExecuteMask||
                entry.Mask&nativeCustodyMutationMask!=0{
                fail("Administrators must be read-only under original FI source custody")
                return
            }
            adminRead=true
        case accountMatches(entry,`NT AUTHORITY\SYSTEM`):
            if entry.Mask&fileReadExecuteMask!=fileReadExecuteMask||
                entry.Mask&nativeCustodyMutationMask!=0{
                fail("SYSTEM must be read-only under original FI source custody")
                return
            }
            systemRead=true
        default:
            fail(fmt.Sprintf("unreviewed principal %q has rights in FI native exclusion subtree",entry.Account))
            return
        }
    }
    if !writerGranted||!adminRead||!systemRead{
        fail("FI native custody requires only the writer Modify and SYSTEM/Administrators ReadExecute")
        return
    }
    report.addCheck(checkPass,label+" desired ACL contract",
        "original NTFS source owner protected: FI service writer only may mutate, SYSTEM/Administrators read-only")
}


// evaluateFirstReleaseRotatingSpoolACL permits exactly two safe v1 phases:
// (1) the installer's protected, Administrators-owned initial spool with the
// FI writer's explicit Modify ACE; (2) a sender-owned replacement created
// during an atomic rollover, with OWNER RIGHTS Modify (and no WRITE_DAC or
// WRITE_OWNER) and Administrators/SYSTEM read-only. The custody parent and
// every other v1 directory still require an administrative owner.
func evaluateFirstReleaseRotatingSpoolACL(report *Report, writer string) {
    const label = "FI spool directory"
    state, ok := aclByLabel(report, label)
    if !ok {
        evaluateFirstReleaseNativeCustodyACL(report, label, writer)
        return
    }
    if !strings.EqualFold(strings.TrimSpace(state.Owner), strings.TrimSpace(writer)) {
        evaluateFirstReleaseNativeCustodyACL(report, label, writer)
        return
    }
    fail := func(reason string) {
        report.addCheck(checkFail, label+" desired ACL contract", reason)
    }
    if strings.TrimSpace(writer)=="" || !state.Protected {
        fail("FI rotating spool requires the exact writer owner and a protected DACL")
        return
    }
    var ownerModify, adminRead, systemRead bool
    for _, entry := range state.Entries {
        if entry.Inherited || entry.Type!="ALLOW" ||
            entry.Flags&(windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE) !=
                (windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE) {
            fail("FI rotating spool contains an inherited, non-allow, or non-inheritable ACE")
            return
        }
        switch {
        case strings.EqualFold(entry.SID, ownerRightsSID):
            if entry.Mask != fileModifyMask || ownerModify {
                fail("FI rotating spool OWNER RIGHTS must grant only Modify once")
                return
            }
            ownerModify=true
        case accountMatches(entry,`BUILTIN\Administrators`):
            if entry.Mask != fileReadExecuteMask || adminRead {
                fail("FI rotating spool Administrators must have read/execute only once")
                return
            }
            adminRead=true
        case accountMatches(entry,`NT AUTHORITY\SYSTEM`):
            if entry.Mask != fileReadExecuteMask || systemRead {
                fail("FI rotating spool SYSTEM must have read/execute only once")
                return
            }
            systemRead=true
        default:
            fail(fmt.Sprintf("unreviewed principal %q has rights in FI rotating spool",entry.Account))
            return
        }
    }
    if !ownerModify || !adminRead || !systemRead {
        fail("FI rotating spool requires OWNER RIGHTS Modify and Administrators/SYSTEM read-only")
        return
    }
    report.addCheck(checkPass,label+" desired ACL contract",
        "FI sender-owned rollover is protected: OWNER RIGHTS Modify without ACL administration; Administrators/SYSTEM read-only")
}
