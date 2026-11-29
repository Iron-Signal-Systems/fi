// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package volumecoverage

import (
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

func anchorFor(t *testing.T,s Source)ExistingAnchor{
    t.Helper()
    return ExistingAnchor{CaptureScopeID:s.CaptureScopeID,VolumeIdentity:s.VolumeIdentity,JournalID:"100",OriginalNextUSN:"200"}
}
func TestHostSourceDeltaRequiresExplicitBootstrapAndPreservesMissingAnchors(t *testing.T){
    p,err:=Build([]DiscoveredVolume{
        {Identity:vol("555555555555"),FileSystem:"NTFS",Local:true,MountPaths:[]string{`C:\`}},
        {Identity:vol("666666666666"),FileSystem:"NTFS",Local:true,MountPaths:[]string{`D:\`}},
    })
    if err!=nil{t.Fatal(err)}
    missing:=vol("777777777777")
    scope,err:=usncapture.VolumeCaptureScopeID(missing)
    if err!=nil{t.Fatal(err)}
    old:=[]ExistingAnchor{
        anchorFor(t,p.Sources[0]),
        {CaptureScopeID:scope,VolumeIdentity:missing,JournalID:"300",OriginalNextUSN:"400"},
    }
    result,err:=CompareAnchors(p,old)
    if err!=nil{t.Fatal(err)}
    if len(result.PreviouslyAnchored)!=1||len(result.NeedsExplicitBootstrap)!=1||
        len(result.MissingPreviouslyAnchored)!=1{
        t.Fatalf("lost new or missing source: %+v",result)
    }
    if result.MissingPreviouslyAnchored[0].OriginalNextUSN!="400"{
        t.Fatal("missing source original cursor was discarded")
    }
}
func TestHostSourceDeltaRejectsUnprovenOrDuplicateAnchors(t *testing.T){
    p,err:=Build([]DiscoveredVolume{{Identity:vol("555555555555"),
        FileSystem:"NTFS",Local:true,MountPaths:[]string{`C:\`}}})
    if err!=nil{t.Fatal(err)}
    valid:=anchorFor(t,p.Sources[0])
    corrupted:=valid
    corrupted.JournalID=""
    if _,err:=CompareAnchors(p,[]ExistingAnchor{corrupted});err==nil{
        t.Fatal("missing original journal identity incorrectly accepted")
    }
    if _,err:=CompareAnchors(p,[]ExistingAnchor{valid,valid});err==nil{
        t.Fatal("duplicate source owner accepted")
    }
    corrupted=valid
    corrupted.VolumeIdentity.VolumeSerial="different"
    if _,err:=CompareAnchors(p,[]ExistingAnchor{corrupted});err==nil{
        t.Fatal("source identity changed without explicit rebootstrap")
    }
}
