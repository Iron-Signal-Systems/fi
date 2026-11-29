// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
    "encoding/json"
    "os"
    "path/filepath"
    "strings"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

func stagedFirstReleaseNativeCAndG(t *testing.T)(
    string,[]serviceUSNVolumeCapture,
    map[string]records.NTFSObjectIdentity,string,string,string,
){
    t.Helper()
    native,c:=exampleNativeV2Marker(t)
    witnessG,groupsG,roots:=fixtureVolumeBootstrapWitness(t)
    g:=groupsG[0]
    // The existing single-volume witness fixture uses the same GUID as C
    // but a different serial. Physical C and G must be different volumes.
    g.VolumeIdentity.VolumeGUID=strings.Replace(g.VolumeIdentity.VolumeGUID,"11111111","99999999",1)
    gScope,err:=usncapture.VolumeCaptureScopeID(g.VolumeIdentity)
    if err!=nil{t.Fatal(err)}
    g.CaptureScopeID=gScope
    witnessG.Volumes[0].CaptureScopeID=gScope
    witnessG.Volumes[0].VolumeIdentity=g.VolumeIdentity
    witnessG.Volumes[0].Roots[0].ScopeID=gScope
    cRoot:=deferredWindowsIdentity("1")
    roots[c.RepresentativeRoot]=cRoot
    witness:=volumeBootstrapWitness{
        Version:volumeBootstrapWitnessVersion,
        Volumes:[]volumeBootstrapWitnessVolume{{
            CaptureScopeID:c.CaptureScopeID,JournalID:c.JournalID,
            VolumeIdentity:c.VolumeIdentity,OriginalNextUSN:native.NextUSN,
            Roots:[]volumeBootstrapRoot{{
                Path:c.RepresentativeRoot,ScopeID:c.CaptureScopeID,Identity:cRoot,
            }},
        },witnessG.Volumes[0]},
    }
    groups:=[]serviceUSNVolumeCapture{c,g}
    root:=t.TempDir()
    for _,group:=range groups{
        cursor:=usncapture.Cursor{
            Version:usncapture.SchemaVersion,
            ScopeID:group.CaptureScopeID,JournalID:group.JournalID,
            VolumeIdentity:group.VolumeIdentity,NextUSN:"100",
        }
        dir:=filepath.Join(root,group.CaptureScopeID)
        if err:=usncapture.Initialize(dir,cursor);err!=nil{t.Fatal(err)}
        if err:=usncapture.InitializeObservationCursor(dir,cursor);err!=nil{t.Fatal(err)}
    }
    cDir:=filepath.Join(root,c.CaptureScopeID)
    encoded,err:=json.Marshal(native.NativeDirectorySnapshot)
    if err!=nil{t.Fatal(err)}
    cursor:=usncapture.Cursor{
        Version:usncapture.SchemaVersion,
        ScopeID:c.CaptureScopeID,JournalID:c.JournalID,
        VolumeIdentity:c.VolumeIdentity,NextUSN:native.NextUSN,
    }
    if err:=usncapture.InitializeCustodyAnchor(cDir,cursor,encoded,native.WitnessSHA256);err!=nil{t.Fatal(err)}
    if err:=persistNativeV2SourceSeed(cDir,c,native);err!=nil{t.Fatal(err)}
    if err:=commitVolumeBootstrapWitness(root,witness);err!=nil{t.Fatal(err)}
    return root,groups,roots,c.VolumeIdentity.VolumeGUID,cDir,filepath.Join(root,g.CaptureScopeID)
}

func TestV1StagedNativeProofRequiresCProtectedAndGUnfiltered(t *testing.T){
    root,groups,roots,custody,_,_:=stagedFirstReleaseNativeCAndG(t)
    got,err:=verifyFirstReleaseStagedSources(
        root,custody,groups,roots,usncapture.DefaultMaxPendingBytes)
    if err!=nil{t.Fatal(err)}
    if len(got)!=2||
        got[0].SourceKind!=firstReleaseCustodyNeedsProof||
        got[1].SourceKind!=firstReleaseUnfilteredSource||
        got[0].DurableNextUSN!="100"||got[1].DurableNextUSN!="100"{
        t.Fatalf("FI v1 altered original C/G physical journal coverage: %+v",got)
    }
}

func TestV1StagedNativeProofRejectsPartialOrReplacedPhysicalSource(t *testing.T){
    for _,name:=range []string{
        "missing native seed","missing G queue","unexpected source directory",
        "foreign root identity","wrong native custody volume",
    }{
        t.Run(name,func(t *testing.T){
            root,groups,identities,custody,cDir,gDir:=stagedFirstReleaseNativeCAndG(t)
            switch name{
            case "missing native seed":
                if err:=os.Remove(filepath.Join(cDir,nativeV2SeedFilename));err!=nil{t.Fatal(err)}
            case "missing G queue":
                if err:=os.RemoveAll(gDir);err!=nil{t.Fatal(err)}
            case "unexpected source directory":
                if err:=os.Mkdir(filepath.Join(root,"unreviewed-queue"),0700);err!=nil{t.Fatal(err)}
            case "foreign root identity":
                identities[groups[1].RepresentativeRoot]=deferredWindowsIdentity("999")
            case "wrong native custody volume":
                custody=groups[1].VolumeIdentity.VolumeGUID
            }
            if _,err:=verifyFirstReleaseStagedSources(
                root,custody,groups,identities,usncapture.DefaultMaxPendingBytes);err==nil{
                t.Fatal("FI first-release source preflight accepted unproven native or ordinary NTFS custody")
            }
        })
    }
}


func TestV1NativePreActivationRejectsLiveJournalRolloverOrReset(t *testing.T){
    root,groups,roots,custody,_,_:=stagedFirstReleaseNativeCAndG(t)
    proofs,err:=verifyFirstReleaseStagedSources(
        root,custody,groups,roots,usncapture.DefaultMaxPendingBytes)
    if err!=nil{t.Fatal(err)}
    fresh:=func()map[string]records.USNJournalState{
        live:=make(map[string]records.USNJournalState,len(groups))
        for _,group:=range groups{
            state:=testVolumeJournal(group.CaptureScopeID,group.VolumeIdentity.VolumeSerial)
            state.ScopeID=group.CaptureScopeID
            state.JournalID=group.JournalID
            state.VolumeIdentity=group.VolumeIdentity
            state.FirstUSN="90"
            state.LowestValidUSN="0"
            state.NextUSN="400"
            live[group.CaptureScopeID]=state
        }
        return live
    }
    if err:=verifyFirstReleaseLiveSourceContinuity(groups,proofs,custody,fresh());err!=nil{
        t.Fatalf("both native C/G source journals should be admitted: %v",err)
    }
    altered:=append([]firstReleaseStagedSourceProof(nil),proofs...)
    altered[0].SourceKind=firstReleaseUnfilteredSource
    if err:=verifyFirstReleaseLiveSourceContinuity(groups,altered,custody,fresh());err==nil{
        t.Fatal("FI v1 live continuity accepted a custody-volume identity relabeled unfiltered")
    }
    c:=groups[0].CaptureScopeID
    g:=groups[1].CaptureScopeID
    for _,tc:=range []struct{name string;mutate func(map[string]records.USNJournalState)}{
        {"C journal overwritten",func(v map[string]records.USNJournalState){s:=v[c];s.FirstUSN="101";v[c]=s}},
        {"G journal reset",func(v map[string]records.USNJournalState){s:=v[g];s.JournalID="999";v[g]=s}},
        {"C journal behind checkpoint",func(v map[string]records.USNJournalState){s:=v[c];s.NextUSN="99";v[c]=s}},
        {"G journal missing",func(v map[string]records.USNJournalState){delete(v,g)}},
        {"unreviewed extra journal",func(v map[string]records.USNJournalState){v["unknown-volume"]=v[c]}},
    }{
        t.Run(tc.name,func(t *testing.T){
            journals:=fresh()
            tc.mutate(journals)
            if err:=verifyFirstReleaseLiveSourceContinuity(groups,proofs,custody,journals);err==nil{
                t.Fatal("FI v1 accepted missing, reset, overwritten or unreviewed physical USN journal")
            }
        })
    }
}
