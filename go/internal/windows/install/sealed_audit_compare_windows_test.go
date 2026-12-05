// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import (
    "strings"
    "testing"
)

func TestSealedHelperAuditNativeACLComparison(t *testing.T) {
    desired := desiredFirstReleaseNativeCustodySDDL("S-1-5-21-1-2-3-1001")
    cases := []struct{name, actual string; equal bool}{
        {"identical", desired, true},
        {"native auto-inherited flag", strings.Replace(desired,"D:P(","D:PAI(",1),true},
        {"unprotected", strings.Replace(desired,"D:P(","D:(",1),false},
        {"changed owner", strings.Replace(desired,"O:BA","O:SY",1),false},
        {"changed writer", strings.Replace(desired,"-1001","-1002",1),false},
        {"changed inheritance", strings.Replace(desired,"OICI","OI",1),false},
        {"unexpected principal", desired+"(A;OICI;FA;;;WD)",false},
        {"changed mask", strings.Replace(desired,"0x001200A9","0x001F01FF",1),false},
    }
    for _, tc := range cases {
        t.Run(tc.name,func(t *testing.T){
            got,err:=sameProtectedAuditDACL(tc.actual,desired)
            if err!=nil||got!=tc.equal {t.Fatalf("equal=%t expected=%t err=%v",got,tc.equal,err)}
        })
    }
}
