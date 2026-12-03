// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.

//go:build windows

package install

import "testing"

func TestCRLAPIKeyACLExactPrincipals(t *testing.T) {
    const service = "S-1-5-21-111111111-222222222-333333333-1010"
    fixture := func() ACLState {
        return ACLState{
            Owner: `BUILTIN\Administrators`, Protected: true,
            Entries: []ACLEntry{
                {Type: "ALLOW", SID: "S-1-5-18", Mask: fileFullControlMask},
                {Type: "ALLOW", SID: "S-1-5-32-544", Mask: fileFullControlMask},
            },
        }
    }
    state := fixture()
    granted, err := inspectCRLAPIKeyACL(state, service)
    if err != nil || granted { t.Fatalf("pregrant: %t %v", granted, err) }
    state.Entries = append(state.Entries, ACLEntry{Type: "ALLOW", SID: service, Mask: cngKeyFileReadMask})
    granted, err = inspectCRLAPIKeyACL(state, service)
    if err != nil || !granted { t.Fatalf("postgrant: %t %v", granted, err) }

    for _, tc := range []struct{
        name string
        change func(*ACLState)
    }{
        {"unprotected", func(s *ACLState){ s.Protected = false }},
        {"foreign owner", func(s *ACLState){ s.Owner = "foreign" }},
        {"foreign reader", func(s *ACLState){ s.Entries = append(s.Entries, ACLEntry{Type:"ALLOW", SID:"S-1-1-0", Mask:cngKeyFileReadMask}) }},
        {"inherited", func(s *ACLState){ s.Entries[0].Inherited = true }},
        {"unsupported ACE", func(s *ACLState){ s.Entries[0].Type = "UNKNOWN" }},
        {"duplicate", func(s *ACLState){ s.Entries = append(s.Entries, s.Entries[0]) }},
        {"denied", func(s *ACLState){ s.Entries[0].Type = "DENY" }},
        {"missing admin", func(s *ACLState){ s.Entries = s.Entries[:1] }},
        {"overprivileged refresher", func(s *ACLState){ s.Entries = append(s.Entries, ACLEntry{Type:"ALLOW", SID:service, Mask:fileFullControlMask}) }},
    } {
        t.Run(tc.name, func(t *testing.T){
            s := fixture()
            tc.change(&s)
            if _, err := inspectCRLAPIKeyACL(s, service); err == nil { t.Fatal("unsafe ACL admitted") }
        })
    }
    if _, err := inspectCRLAPIKeyACL(fixture(), "S-1-5-18"); err == nil { t.Fatal("SYSTEM admitted as refresher") }
}
