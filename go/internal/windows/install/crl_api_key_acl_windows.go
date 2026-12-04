// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.

//go:build windows

package install

import (
    "errors"
    "fmt"
    "strings"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/config"
    "golang.org/x/sys/windows"
)

const crlAPIKeyACLLabel = "FI CRL API CNG private key"

const crlKeyCreatorOwnerSID = "S-1-3-0"

type crlKeyACLDisposition struct{
    granted bool
    normalize bool
}

// Windows machine CNG keys may start with an explicit CREATOR OWNER ACE.
// It is a Windows placeholder, not a third service account. During fresh
// installation only, recognize that native default and normalize the exact
// dedicated key DACL. Never admit it in the installed final state.
func classifyCRLAPIKeyACL(state ACLState, serviceSID string) (crlKeyACLDisposition, error) {
    var out crlKeyACLDisposition
    sid, err := windows.StringToSid(serviceSID)
    if err != nil || sid == nil || !strings.HasPrefix(serviceSID,"S-1-5-21-") {
        return out, errors.New("distinct domain CRL refresher SID required")
    }
    if !state.Protected || !isAdministrativeOwner(state.Owner) {
        return out, errors.New("CRL API private key requires a protected, administratively owned DACL")
    }
    seen := make(map[string]bool)
    for _, ace := range state.Entries {
        if ace.Type != "ALLOW" || ace.Inherited || ace.Flags != 0 || seen[ace.SID] {
            return out, fmt.Errorf("CRL API key has duplicate, inherited, denied or unsupported ACE: sid=%s type=%s flags=0x%02X mask=0x%08X inherited=%t",ace.SID,ace.Type,ace.Flags,ace.Mask,ace.Inherited)
        }
        seen[ace.SID] = true
        switch ace.SID {
        case "S-1-5-18", "S-1-5-32-544":
            if ace.Mask != fileFullControlMask {
                return out, fmt.Errorf("CRL API key administrative ACE must be exact FullControl: sid=%s mask=0x%08X",ace.SID,ace.Mask)
            }
        case serviceSID:
            if ace.Mask != cngKeyFileReadMask {
                return out, fmt.Errorf("CRL refresher private key ACE must be exact Read: mask=0x%08X",ace.Mask)
            }
            out.granted=true
        case crlKeyCreatorOwnerSID:
            // Remove this known provider default instead of propagating
            // it into the final DACL. Only normal file permissions or
            // generic read/write/execute/all bits may be present.
            if ace.Mask==0||ace.Mask & ^uint32(fileFullControlMask|0xF0000000)!=0{
                return out,fmt.Errorf("unsupported CNG CREATOR OWNER ACE mask=0x%08X",ace.Mask)
            }
            out.normalize=true
        default:
            return out, fmt.Errorf("CRL API key has unexpected principal %s mask=0x%08X", ace.SID,ace.Mask)
        }
    }
    if !seen["S-1-5-18"] || !seen["S-1-5-32-544"] {
        return out, errors.New("CRL API key missing SYSTEM or Administrators ACE")
    }
    return out, nil
}

func inspectCRLAPIKeyACL(state ACLState, serviceSID string) (bool,error){
    disposition,err:=classifyCRLAPIKeyACL(state,serviceSID)
    if err!=nil{return false,err}
    if disposition.normalize{return false,errors.New("CRL API key retains native CREATOR OWNER ACE; exact installed DACL not established")}
    return disposition.granted,nil
}

func desiredCRLAPIKeyDACL(state ACLState,serviceSID string,previous string)(string,error){
    disposition,err:=classifyCRLAPIKeyACL(state,serviceSID)
    if err!=nil{return "",err}
    if disposition.normalize{
        // The caller has already bound the exact certificate, machine
        // key path, administrative owner and authoritative service SID.
        // Only DACL is written. Owner and SACL are not touched.
        return fmt.Sprintf("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x%08X;;;%s)",cngKeyFileReadMask,serviceSID),nil
    }
    if disposition.granted{return previous,nil}
    return appendCNGKeyReadACE(previous,serviceSID)
}

// reconcileCRLAPIKeyACL is a transaction component, to be called only from
// the approved, stopped-service fresh installer before listener activation.
// It validates the exact certificate and role SID before any mutation.
// A caller must retain and execute the returned rollback on later failure.
func reconcileCRLAPIKeyACL(settings config.CRLAPISettings, sourceID string, trust config.TransportTrustConfig, refresher DesiredFIIdentity) (func() error, error) {
    if refresher.Role != "FICRLRefresher" || strings.TrimSpace(refresher.Account) == "" {
        return nil, errors.New("approved FICRLRefresher identity required")
    }
    serviceSID, err := authoritativeDesiredFIIdentitySID(refresher)
    if err != nil { return nil, err }
    path, err := inspectCRLAPIIdentity(settings, sourceID, trust, time.Now())
    if err != nil { return nil, err }
    state, err := discoverACL(path, crlAPIKeyACLLabel)
    if err != nil { return nil, err }
    disposition, err := classifyCRLAPIKeyACL(state, serviceSID.String())
    if err != nil { return nil, err }
    if disposition.granted && !disposition.normalize { return func() error { return nil }, nil }

    previous, err := captureNamedSecurityDescriptorSDDL(path)
    if err != nil { return nil, err }
    desired, err := desiredCRLAPIKeyDACL(state, serviceSID.String(),previous)
    if err != nil { return nil, err }
    // Check that the certificate still maps to this key and its DACL has
    // not drifted since inspection. Installer owns an offline transaction.
    currentPath, err := inspectCRLAPIIdentity(settings, sourceID, trust, time.Now())
    if err != nil { return nil, err }
    if !strings.EqualFold(currentPath, path) {
        return nil, errors.New("CRL API machine key mapping changed")
    }
    current, err := captureNamedSecurityDescriptorSDDL(path)
    if err != nil { return nil, err }
    if current != previous { return nil, errors.New("CRL API key DACL changed before mutation") }
    fresh, err := discoverACL(path, crlAPIKeyACLLabel)
    if err != nil { return nil, err }
    observed,err:=classifyCRLAPIKeyACL(fresh,serviceSID.String())
    if err!=nil||observed!=disposition{
        return nil,errors.Join(errors.New("CRL API key ACL changed during inspection"),err)
    }
    freshDesired,err:=desiredCRLAPIKeyDACL(fresh,serviceSID.String(),current)
    if err!=nil||freshDesired!=desired{return nil,errors.Join(errors.New("CRL API desired key ACL changed during inspection"),err)}
    rollback := func() error {
        // Restore only this key DACL. Preserve the existing owner and SACL.
        if err := setNamedDACLFromSDDL(path, previous); err != nil { return err }
        restored, err := captureNamedSecurityDescriptorSDDL(path)
        if err != nil { return err }
        if restored != previous { return errors.New("CRL API key ACL rollback readback mismatch") }
        return nil
    }
    if err := setNamedDACLFromSDDL(path, desired); err != nil {
        return nil, errors.Join(err, rollback())
    }
    verified, err := discoverACL(path, crlAPIKeyACLLabel)
    if err != nil { return nil, errors.Join(err, rollback()) }
    granted, err := inspectCRLAPIKeyACL(verified, serviceSID.String())
    if err != nil || !granted {
        return nil, errors.Join(errors.New("CRL API key ACL readback failed"), err, rollback())
    }
    return rollback, nil
}
