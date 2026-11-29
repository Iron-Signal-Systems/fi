// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package volumecoverage

import (
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

func vol(s string)records.VolumeIdentity{
 return records.VolumeIdentity{MethodVersion:"ntfs-volume/1",
    VolumeGUID:`\\?\Volume{11111111-2222-3333-4444-`+s+`}\`,VolumeSerial:"9"}
}
func TestAllLocalNTFSIndependentOfGovernedRoots(t *testing.T){
    // The governed root is not input authority for server-wide inventory.
    plan,err:=Build([]DiscoveredVolume{
        {Identity:vol("555555555555"),FileSystem:"NTFS",Local:true,MountPaths:[]string{`C:\`}},
        {Identity:vol("666666666666"),FileSystem:"NTFS",Local:true,MountPaths:[]string{`D:\`,`G:\`}},
        {Identity:vol("666666666666"),FileSystem:"ntfs",Local:true,MountPaths:[]string{`G:\`}},
    })
    if err!=nil{t.Fatal(err)}
    if len(plan.Sources)!=2||len(plan.Gaps)!=0{
        t.Fatalf("wanted two unique source volumes, got sources=%d gaps=%+v",len(plan.Sources),plan.Gaps)
    }
    foundAliases:=false
    for _,source:=range plan.Sources {
        if len(source.MountPaths)==2{foundAliases=true}
        if !strings.HasPrefix(source.CaptureScopeID,"volume-"){t.Fatal("missing physical-volume source identity")}
    }
    if !foundAliases{t.Fatal("two aliases to the same NTFS volume were not merged")}
}
func TestUnknownVolumesAreNotSilentSuccessfulCoverage(t *testing.T){
    plan,err:=Build([]DiscoveredVolume{
        {FileSystem:"NTFS",Local:true,MountPaths:[]string{`D:\`},DiscoveryError:"access denied"},
        {FileSystem:"ReFS",Local:true,MountPaths:[]string{`R:\`}},
        {FileSystem:"NTFS",Local:false,MountPaths:[]string{`X:\`}},
        {FileSystem:"NTFS",Local:true,MountPaths:nil},
    })
    if err!=nil{t.Fatal(err)}
    if len(plan.Sources)!=0||len(plan.Gaps)!=4{t.Fatalf("silent volume omission: %+v",plan)}
}
func TestInvalidIdentityAndUnknownInventoryFailClosed(t *testing.T){
    if _,err:=Build(nil);err==nil{t.Fatal("empty discovery was mistaken for covered host")}
    if _,err:=Build([]DiscoveredVolume{{Local:true,FileSystem:"NTFS",MountPaths:[]string{`C:\`}}});err==nil{
        t.Fatal("unproven volume identity was assigned capture ownership")
    }
    if _,err:=Build([]DiscoveredVolume{{Local:true,FileSystem:"NTFS",MountPaths:[]string{`\\server\share`}}});err==nil{
        t.Fatal("network share became local capture source")
    }
}

func TestConflictingNativeGUIDOrMountAliasesBlockCoverage(t *testing.T){
    original:=vol("555555555555")
    changed:=original
    changed.VolumeSerial="999"
    if _,err:=Build([]DiscoveredVolume{
        {Identity:original,FileSystem:"NTFS",Local:true,MountPaths:[]string{`C:\`}},
        {Identity:changed,FileSystem:"NTFS",Local:true,MountPaths:[]string{`D:\`}},
    });err==nil{t.Fatal("one native GUID assigned multiple source identities")}
    if _,err:=Build([]DiscoveredVolume{
        {Identity:vol("555555555555"),FileSystem:"NTFS",Local:true,MountPaths:[]string{`C:\`}},
        {Identity:vol("666666666666"),FileSystem:"NTFS",Local:true,MountPaths:[]string{`c:\`}},
    });err==nil{t.Fatal("mount alias conflict incorrectly yielded two capture owners")}
}

func TestRepresentativeRootPrefersDriveLetterOverOtherVolumeMountFolder(t *testing.T){
    plan,err:=Build([]DiscoveredVolume{{
        Identity:vol("777777777777"),FileSystem:"NTFS",Local:true,
        MountPaths:[]string{`C:\Mount\AnotherVolume\`,`G:\`},
    }})
    if err!=nil{t.Fatal(err)}
    if len(plan.Sources)!=1||plan.Sources[0].RepresentativeRoot!=`G:\`{
        t.Fatalf("root selection could measure the mounting disk, not source: %+v",plan.Sources)
    }
}
