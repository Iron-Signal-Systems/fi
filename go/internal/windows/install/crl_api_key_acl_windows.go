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

// Admit only a protected, administratively owned key with explicit,
// non-inherited ALLOW ACEs for SYSTEM, Administrators and (optionally)
// the exact CRL refresher SID. Reject unexpected ACEs rather than erasing
// permissions on an unrecognized key. This does not touch evidence keys.
func inspectCRLAPIKeyACL(state ACLState, serviceSID string) (bool, error) {
    sid, err := windows.StringToSid(serviceSID)
    if err != nil || sid == nil || serviceSID == "S-1-5-18" || serviceSID == "S-1-5-32-544" {
        return false, errors.New("distinct CRL refresher SID required")
    }
    if !state.Protected || !isAdministrativeOwner(state.Owner) {
        return false, errors.New("CRL API private key requires a protected, administratively owned DACL")
    }
    seen := make(map[string]bool)
    for _, ace := range state.Entries {
        if ace.Type != "ALLOW" || ace.Inherited || ace.Flags != 0 || seen[ace.SID] {
            return false, errors.New("CRL API key has duplicate, inherited, denied or unsupported ACE")
        }
        seen[ace.SID] = true
        switch ace.SID {
        case "S-1-5-18", "S-1-5-32-544":
            if ace.Mask != fileFullControlMask {
                return false, errors.New("CRL API key administrative ACE must be exact FullControl")
            }
        case serviceSID:
            if ace.Mask != cngKeyFileReadMask {
                return false, errors.New("CRL refresher private key ACE must be exact Read")
            }
        default:
            return false, fmt.Errorf("CRL API key has unexpected principal %s", ace.SID)
        }
    }
    if !seen["S-1-5-18"] || !seen["S-1-5-32-544"] {
        return false, errors.New("CRL API key missing SYSTEM or Administrators ACE")
    }
    return seen[serviceSID], nil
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
    granted, err := inspectCRLAPIKeyACL(state, serviceSID.String())
    if err != nil { return nil, err }
    if granted { return func() error { return nil }, nil }

    previous, err := captureNamedSecurityDescriptorSDDL(path)
    if err != nil { return nil, err }
    desired, err := appendCNGKeyReadACE(previous, serviceSID.String())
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
    if granted, err := inspectCRLAPIKeyACL(fresh, serviceSID.String()); err != nil || granted {
        return nil, errors.Join(errors.New("CRL API key ACL changed during inspection"), err)
    }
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
    granted, err = inspectCRLAPIKeyACL(verified, serviceSID.String())
    if err != nil || !granted {
        return nil, errors.Join(errors.New("CRL API key ACL readback failed"), err, rollback())
    }
    return rollback, nil
}
