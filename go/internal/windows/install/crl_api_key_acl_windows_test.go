// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.

//go:build windows

package install

import (
 "strings"
 "testing"
 "golang.org/x/sys/windows"
)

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


func TestCRLAPIKeyNativeCreatorOwnerIsNormalizedNotGranted(t *testing.T){
 const service="S-1-5-21-111111111-222222222-333333333-1010"
 const previous="O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;CO)"
 state:=ACLState{Owner:`BUILTIN\Administrators`,Protected:true,Entries:[]ACLEntry{
  {Type:"ALLOW",SID:"S-1-5-18",Mask:fileFullControlMask},
  {Type:"ALLOW",SID:"S-1-5-32-544",Mask:fileFullControlMask},
  {Type:"ALLOW",SID:crlKeyCreatorOwnerSID,Mask:fileFullControlMask},
 }}
 disposition,err:=classifyCRLAPIKeyACL(state,service)
 if err!=nil||disposition.granted||!disposition.normalize{t.Fatalf("native CNG default rejected: %+v %v",disposition,err)}
 if _,err:=inspectCRLAPIKeyACL(state,service);err==nil{t.Fatal("native default admitted as final installed ACL")}
 desired,err:=desiredCRLAPIKeyDACL(state,service,previous)
 if err!=nil{t.Fatal(err)}
 expected:="D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x00120089;;;"+service+")"
 if desired!=expected||strings.Contains(desired,";;;CO"){t.Fatalf("unexpected normalization: %s",desired)}
 if _,err:=windows.SecurityDescriptorFromString(desired);err!=nil{t.Fatalf("native SDDL parser rejected desired DACL: %v",err)}
 state.Entries=append(state.Entries[:2],ACLEntry{Type:"ALLOW",SID:service,Mask:cngKeyFileReadMask})
 if granted,err:=inspectCRLAPIKeyACL(state,service);err!=nil||!granted{t.Fatalf("exact normalized ACL rejected: %t %v",granted,err)}
 state.Entries=append(state.Entries,ACLEntry{Type:"ALLOW",SID:crlKeyCreatorOwnerSID,Mask:fileFullControlMask})
 disposition,err=classifyCRLAPIKeyACL(state,service)
 if err!=nil||!disposition.granted||!disposition.normalize{t.Fatal("reused CNG key requires normalization even if Read already granted")}
 state.Entries=append(state.Entries,ACLEntry{Type:"ALLOW",SID:"S-1-1-0",Mask:cngKeyFileReadMask})
 if _,err:=desiredCRLAPIKeyDACL(state,service,previous);err==nil{t.Fatal("unexpected principal accepted for automatic normalization")}
}
