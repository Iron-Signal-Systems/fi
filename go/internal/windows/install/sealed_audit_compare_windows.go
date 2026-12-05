// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import (
    "errors"
    "unsafe"

    "golang.org/x/sys/windows"
)

// Compare native owner, protection and exact ordered ACE semantics, not SDDL
// serialization. NTFS can add auto-inheritance bookkeeping (AI/AR) to a
// protected descriptor. Those control bits are not effective access grants.
// The fresh native seed witness is still independently verified before SCM
// activation; never rewrite a sealed directory to normalize its string.
func sameProtectedAuditDACL(actual, desired string) (bool, error) {
    a, err := windows.SecurityDescriptorFromString(actual)
    if err != nil { return false, err }
    b, err := windows.SecurityDescriptorFromString(desired)
    if err != nil { return false, err }
    ao, _, err := a.Owner()
    if err != nil { return false, err }
    bo, _, err := b.Owner()
    if err != nil { return false, err }
    if ao == nil || bo == nil || ao.String() != bo.String() { return false, nil }
    ac, _, err := a.Control()
    if err != nil { return false, err }
    bc, _, err := b.Control()
    if err != nil { return false, err }
    if ac & windows.SE_DACL_PROTECTED == 0 || bc & windows.SE_DACL_PROTECTED == 0 { return false, nil }
    ad, _, err := a.DACL()
    if err != nil { return false, err }
    bd, _, err := b.DACL()
    if err != nil { return false, err }
    if ad == nil || bd == nil || ad.AceCount != bd.AceCount { return false, nil }
    for i := uint16(0); i < ad.AceCount; i++ {
        var x, y *windows.ACCESS_ALLOWED_ACE
        if err := windows.GetAce(ad, uint32(i), &x); err != nil { return false, err }
        if err := windows.GetAce(bd, uint32(i), &y); err != nil { return false, err }
        if x == nil || y == nil { return false, errors.New("FI helper ACL: missing native ACE") }
        if x.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
            y.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
            x.Header.AceFlags != y.Header.AceFlags ||
            x.Header.AceSize != y.Header.AceSize ||
            x.Mask != y.Mask { return false, nil }
        xs := (*windows.SID)(unsafe.Pointer(&x.SidStart))
        ys := (*windows.SID)(unsafe.Pointer(&y.SidStart))
        if xs.String() != ys.String() { return false, nil }
    }
    return true, nil
}
