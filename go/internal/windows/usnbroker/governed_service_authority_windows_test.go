// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package usnbroker

import (
    "strings"
    "testing"

    "golang.org/x/sys/windows"
)

func TestGovernedCollectorBrokerAuthorityIsObjectOnly(t *testing.T){
    for operation:=uint16(0);operation<=16;operation++{
        want:=operation==operationSACL||operation==operationContainment
        if got:=governedCollectorOperationAllowed(operation);got!=want{
            t.Fatalf("governed collector operation %d allowed=%v want=%v",operation,got,want)
        }
    }
    if governedCollectorOperationAllowed(65535){t.Fatal("unknown operation authorized")}
}

func TestGovernedCollectorPipeAccessIsExplicitAndDistinct(t *testing.T){
    parse:=func(s string)*windows.SID{
        t.Helper()
        sid,err:=windows.StringToSid(s)
        if err!=nil{t.Fatal(err)}
        return sid
    }
    collector:=parse("S-1-5-80-1-2-3-4-5")
    helper:=parse("S-1-5-80-6-7-8-9-10")
    governed:=parse("S-1-5-80-11-12-13-14-15")
    legacy,err:=pipeSecurityAttributes(collector,helper)
    if err!=nil{t.Fatal(err)}
    if strings.Contains(legacy.SecurityDescriptor.String(),governed.String()){
        t.Fatal("unregistered governed collector admitted to legacy pipe")
    }
    updated,err:=pipeSecurityAttributes(collector,helper,governed)
    if err!=nil{t.Fatal(err)}
    descriptor:=updated.SecurityDescriptor.String()
    for _,sid:=range []*windows.SID{collector,helper,governed}{
        if !strings.Contains(descriptor,sid.String()){t.Fatalf("missing service SID %s: %s",sid.String(),descriptor)}
    }
    if _,err:=pipeSecurityAttributes(collector,helper,collector);err==nil{t.Fatal("shared collector identity admitted")}
    if _,err:=pipeSecurityAttributes(collector,helper,helper);err==nil{t.Fatal("shared helper identity admitted")}
    if _,err:=pipeSecurityAttributes(collector,helper,governed,governed);err==nil{t.Fatal("multiple governed identities admitted")}
}
