// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package transportsender

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestReplacementSpoolDACLSDDLIsProtectedAndUsesOwnerRights(
	t *testing.T,
) {
	t.Parallel()

	sddl := replacementSpoolDACLSDDL()
	// The v1 sender can no longer use the retired rotating-spool contract
	// that granted Administrators and SYSTEM FullControl. This directory is
	// under the captured source's FI-only exclusion subtree.
	if strings.Contains(sddl, ";FA;;;BA)") ||
		strings.Contains(sddl, ";FA;;;SY)") ||
		!strings.Contains(sddl, "0x001200A9;;;BA)") ||
		!strings.Contains(sddl, "0x001200A9;;;SY)") {
		t.Fatalf("FI v1 rollover would grant non-FI source mutation: %s", sddl)
	}
	if !strings.Contains(
		sddl,
		";;;OW)",
	) {
		t.Fatalf(
			"replacement spool DACL does not contain OWNER RIGHTS ACE: %s",
			sddl,
		)
	}

	descriptor, err := windows.SecurityDescriptorFromString(
		sddl,
	)
	if err != nil {
		t.Fatalf(
			"parse replacement spool DACL: %v",
			err,
		)
	}

	control, _, err := descriptor.Control()
	if err != nil {
		t.Fatalf(
			"read replacement spool DACL control: %v",
			err,
		)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatal(
			"replacement spool DACL is not protected",
		)
	}

	if activeSpoolModifyMask&
		uint32(
			windows.WRITE_DAC|
				windows.WRITE_OWNER,
		) != 0 {
		t.Fatalf(
			"active spool Modify mask unexpectedly includes ACL-administration rights: 0x%08X",
			activeSpoolModifyMask,
		)
	}
}


// This runs against actual Windows NTFS security APIs. String-only SDDL
// assertions cannot establish that the live replacement directory has the
// effective protected DACL the v1 sender will promote into the spool path.
func TestSecureReplacementSpoolDirectoryNativeDACLReadback(t *testing.T) {
    next := filepath.Join(t.TempDir(), ".fi-spool-next-test")
    if err:=os.Mkdir(next,0700);err!=nil{t.Fatal(err)}
    if err:=secureReplacementSpoolDirectory(next);err!=nil{t.Fatal(err)}
    sd,err:=windows.GetNamedSecurityInfo(next,windows.SE_FILE_OBJECT,
        windows.DACL_SECURITY_INFORMATION)
    if err!=nil{t.Fatal(err)}
    if sd==nil{t.Fatal("Windows did not return the replacement DACL")}
    control,_,err:=sd.Control()
    if err!=nil{t.Fatal(err)}
    if control&windows.SE_DACL_PROTECTED==0{t.Fatal("native DACL not protected")}
    dacl,_,err:=sd.DACL()
    if err!=nil||dacl==nil{t.Fatalf("replacement DACL missing: %v",err)}
    if dacl.AceCount!=3{t.Fatalf("native replacement DACL has %d ACEs, expected 3",dacl.AceCount)}
    expected:=map[string]uint32{
        "S-1-5-32-544":0x001200A9, // BUILTIN Administrators read/execute
        "S-1-5-18":0x001200A9,     // SYSTEM read/execute
        "S-1-3-4":activeSpoolModifyMask, // OWNER RIGHTS only
    }
    for i:=uint16(0);i<dacl.AceCount;i++{
        var ace *windows.ACCESS_ALLOWED_ACE
        if err:=windows.GetAce(dacl,uint32(i),&ace);err!=nil||ace==nil{
            t.Fatalf("read native ACE %d: %v",i,err)
        }
        if ace.Header.AceType!=windows.ACCESS_ALLOWED_ACE_TYPE ||
            ace.Header.AceFlags&windows.INHERITED_ACE!=0 ||
            ace.Header.AceFlags&(windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE)!=
                windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE {
            t.Fatalf("unsafe native ACE type/flags at %d: %+v",i,ace.Header)
        }
        sid:=(*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
        required,ok:=expected[sid]
        if !ok||uint32(ace.Mask)!=required{
            t.Fatalf("unexpected native replacement spool ACE: SID=%s mask=0x%08X",sid,ace.Mask)
        }
        delete(expected,sid)
    }
    if len(expected)!=0{t.Fatalf("missing required native ACEs: %v",expected)}
}
