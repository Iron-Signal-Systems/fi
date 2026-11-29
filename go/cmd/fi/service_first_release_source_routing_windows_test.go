// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
    "errors"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

func TestFirstReleaseCAndGPhysicalSourcesRetainOutsideCustody(t *testing.T){
    _,_,journal:=nativeDeferredWindowsSource(t)
    c:=serviceUSNVolumeCapture{
        CaptureScopeID:journal.ScopeID,
        RepresentativeRoot:`C:\`,
        JournalID:journal.JournalID,
        VolumeIdentity:journal.VolumeIdentity,
    }
    gVolume:=records.VolumeIdentity{
        MethodVersion:"ntfs-volume/1",
        VolumeGUID:`\\?\Volume{99999999-2222-3333-4444-555555555555}\`,
        VolumeSerial:"9",
    }
    gScope,err:=usncapture.VolumeCaptureScopeID(gVolume)
    if err!=nil{t.Fatal(err)}
    g:=serviceUSNVolumeCapture{
        CaptureScopeID:gScope,RepresentativeRoot:`G:\`,
        JournalID:"21",VolumeIdentity:gVolume,
        GovernedRoots:[]string{`G:\FI-Test`},
    }
    plans,err:=planFirstReleasePhysicalSources(
        []serviceUSNVolumeCapture{c,g},journal.VolumeIdentity.VolumeGUID)
    if err!=nil{t.Fatal(err)}
    if len(plans)!=2||
        plans[0].SourceKind!=firstReleaseCustodyNeedsProof||
        plans[1].SourceKind!=firstReleaseUnfilteredSource||
        plans[0].ScopeID!=c.CaptureScopeID||
        plans[1].ScopeID!=g.CaptureScopeID{
        t.Fatalf("FI v1 physical source plan dropped G: or silently granted C: exclusion: %+v",plans)
    }
    if _,err:=planFirstReleasePhysicalSources(
        []serviceUSNVolumeCapture{g},journal.VolumeIdentity.VolumeGUID);
        !errors.Is(err,usncapture.ErrConflict){
        t.Fatalf("missing original C: custody source silently excluded: %v",err)
    }
    if _,err:=planFirstReleasePhysicalSources(
        []serviceUSNVolumeCapture{c,c,g},journal.VolumeIdentity.VolumeGUID);
        !errors.Is(err,usncapture.ErrConflict){
        t.Fatalf("duplicate physical source owner accepted: %v",err)
    }
    foreign:=c
    foreign.JournalID="021"
    if _,err:=planFirstReleasePhysicalSources(
        []serviceUSNVolumeCapture{foreign,g},journal.VolumeIdentity.VolumeGUID);
        !errors.Is(err,usncapture.ErrConflict){
        t.Fatalf("noncanonical journal identity accepted: %v",err)
    }
    foreign=c
    foreign.CaptureScopeID="volume-ffffffffffffffffffffffffffffffff"
    if _,err:=planFirstReleasePhysicalSources(
        []serviceUSNVolumeCapture{foreign,g},journal.VolumeIdentity.VolumeGUID);
        !errors.Is(err,usncapture.ErrConflict){
        t.Fatalf("changed source identity accepted: %v",err)
    }
}
