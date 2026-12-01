// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ntfs

import (
    "syscall"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

func TestProjectBaselineNamespaceUsesPhysicalVolumeAndNativePath(t *testing.T){
    makePath:=func(s string)string{
        u,err:=syscall.UTF16FromString(s)
        if err!=nil{t.Fatal(err)}
        return utf16LEBase64URL(u[:len(u)-1])
    }
    v:=records.VolumeIdentity{VolumeGUID:`\\?\Volume{abc}\`}
    server:=BaselineNamespace{Requested:`G:\`,Volume:v,
        ResolvedUTF16LEBase64URL:makePath(`\\?\Volume{abc}\`)}
    governed:=BaselineNamespace{Requested:`C:\mount\FI-Test`,Volume:v,
        ResolvedUTF16LEBase64URL:makePath(`\\?\Volume{abc}\FI-Test`)}
    path,ok,err:=ProjectBaselineNamespace(server,governed)
    if err!=nil||!ok||path!=`G:\FI-Test`{t.Fatalf("projected %q %v %v",path,ok,err)}
    foreign:=governed
    foreign.Volume.VolumeGUID=`\\?\Volume{other}\`
    if _,ok,err:=ProjectBaselineNamespace(server,foreign);ok||err!=nil{t.Fatalf("foreign volume intersected: %v %v",ok,err)}
    malformed:=governed
    malformed.ResolvedUTF16LEBase64URL="!"
    if _,_,err:=ProjectBaselineNamespace(server,malformed);err==nil{t.Fatal("unproven namespace accepted")}
    wrong:=governed
    wrong.ResolvedUTF16LEBase64URL=makePath(`\\?\Volume{different}\FI-Test`)
    if _,_,err:=ProjectBaselineNamespace(server,wrong);err==nil{t.Fatal("contradictory native paths accepted")}
}
