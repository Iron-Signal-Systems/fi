// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
//
// Package volumecoverage transforms an authoritative host volume inventory
// into a fail-closed NTFS source plan. It deliberately does NOT infer volumes
// from configured governed roots or perform a live USN journal read.
package volumecoverage

import (
    "errors"
    "fmt"
    "sort"
    "strings"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

// DiscoveredVolume comes from native host-volume discovery, not from FI
// governed-root configuration. MountPaths are Windows local volume mount paths
// (drive-letter roots or mounted folders) and can contain aliases.
type DiscoveredVolume struct {
    NativeVolumeName string
    Identity records.VolumeIdentity
    FileSystem string
    Local bool
    MountPaths []string
    DiscoveryError string
}

// Source represents exactly one candidate raw USN source per physical NTFS
// volume. Journal health/anchor validation is a separate required gate.
type Source struct {
    CaptureScopeID string
    VolumeIdentity records.VolumeIdentity
    MountPaths []string
    RepresentativeRoot string
}

// Gap represents a volume with unproven coverage. Never omit such volumes.
type Gap struct {
    NativeVolumeName string
    MountPaths []string
    Code string
    Detail string
}

type Plan struct {
    Sources []Source
    Gaps []Gap
}

// Build rejects unknown inventory and duplicate/ambiguous source identity;
// a recognized unmounted/unreadable volume is surfaced as an explicit gap.
// Live cursor ownership remains entirely in the FI source supervisor.
func Build(volumes []DiscoveredVolume) (Plan,error) {
    if len(volumes)==0 {return Plan{},errors.New("FI server-wide coverage has no authoritative host-volume inventory")}
    var result Plan
    byScope:=make(map[string]int)
    byGUID:=make(map[string]records.VolumeIdentity)
    byPath:=make(map[string]string)
    for index,item:=range volumes {
        paths,err:=normalizeMountPaths(item.MountPaths)
        if err!=nil{return Plan{},fmt.Errorf("volume[%d] mount paths: %w",index,err)}
        volumeName:=item.NativeVolumeName
        if volumeName==""{volumeName=item.Identity.VolumeGUID}
        gap:=func(code,detail string){
            result.Gaps=append(result.Gaps,Gap{NativeVolumeName:volumeName,MountPaths:paths,Code:code,Detail:detail})
        }
        if item.DiscoveryError!=""{
            gap("VolumeDiscoveryFailed",item.DiscoveryError)
            continue
        }
        if !item.Local {
            gap("NonLocalVolume","not a local physical NTFS source")
            continue
        }
        if !strings.EqualFold(strings.TrimSpace(item.FileSystem),"NTFS"){
            gap("NonNTFSVolume",fmt.Sprintf("filesystem=%q; unsupported for native NTFS/USN collection",item.FileSystem))
            continue
        }
        if len(paths)==0 {
            gap("UnMountedNTFSVolume","local NTFS volume has no proven accessible mount path")
            continue
        }
        scope,err:=usncapture.VolumeCaptureScopeID(item.Identity)
        if err!=nil{return Plan{},fmt.Errorf("volume[%d] NTFS identity unproven: %w",index,err)}
        // Two different identities claiming the same native volume GUID, or
        // two different native volumes claiming one mounted path, cannot both
        // be true. Fail the inventory instead of creating duplicate USN owners.
        guidKey:=strings.ToLower(item.Identity.VolumeGUID)
        if previous,exists:=byGUID[guidKey];exists{
            if previous.VolumeSerial!=item.Identity.VolumeSerial||
                previous.MethodVersion!=item.Identity.MethodVersion{
                return Plan{},fmt.Errorf("volume[%d] native volume GUID changed identity during inventory: %s",index,item.Identity.VolumeGUID)
            }
        }else{byGUID[guidKey]=item.Identity}
        for _,path:=range paths{
            pathKey:=strings.ToLower(path)
            if previous,exists:=byPath[pathKey];exists && previous!=scope{
                return Plan{},fmt.Errorf("volume[%d] mount path %q belongs to conflicting volume sources %s and %s",index,path,previous,scope)
            }
            byPath[pathKey]=scope
        }
        if prior,found:=byScope[scope];found{
            source:=&result.Sources[prior]
            if !strings.EqualFold(source.VolumeIdentity.VolumeGUID,item.Identity.VolumeGUID)||
                source.VolumeIdentity.VolumeSerial!=item.Identity.VolumeSerial||
                source.VolumeIdentity.MethodVersion!=item.Identity.MethodVersion {
                return Plan{},fmt.Errorf("volume[%d] source collision: %s",index,scope)
            }
            aliases,err:=normalizeMountPaths(append(append([]string{},source.MountPaths...),paths...))
            if err!=nil{return Plan{},err}
            source.MountPaths=aliases
            source.RepresentativeRoot=representativeMountPath(aliases)
            continue
        }
        byScope[scope]=len(result.Sources)
        result.Sources=append(result.Sources,Source{CaptureScopeID:scope,
            VolumeIdentity:item.Identity,MountPaths:paths,RepresentativeRoot:representativeMountPath(paths)})
    }
    sort.Slice(result.Sources,func(i,j int)bool{return result.Sources[i].CaptureScopeID<result.Sources[j].CaptureScopeID})
    sort.Slice(result.Gaps,func(i,j int)bool{
        if result.Gaps[i].Code!=result.Gaps[j].Code{return result.Gaps[i].Code<result.Gaps[j].Code}
        if result.Gaps[i].NativeVolumeName!=result.Gaps[j].NativeVolumeName{
            return result.Gaps[i].NativeVolumeName<result.Gaps[j].NativeVolumeName
        }
        return strings.Join(result.Gaps[i].MountPaths,";")<strings.Join(result.Gaps[j].MountPaths,";")
    })
    return result,nil
}

// normalizeMountPaths uses Windows spelling regardless of the platform of a
// planning test. Network UNC shares must not become local source owners.
func normalizeMountPaths(paths []string)([]string,error){
    seen:=map[string]string{}
    for _,raw:=range paths {
        p:=strings.TrimSpace(raw)
        if p==""{return nil,errors.New("empty host volume mount path")}
        if len(p)<3||!((p[0]>='A'&&p[0]<='Z')||(p[0]>='a'&&p[0]<='z'))||
            p[1]!=':'||p[2]!='\\' || strings.Contains(p,"/") {
            return nil,fmt.Errorf("not an absolute local Windows volume mount path: %q",raw)
        }
        if !strings.HasSuffix(p,"\\"){p+="\\"}
        key:=strings.ToLower(p)
        if _,found:=seen[key];!found{seen[key]=p}
    }
    keys:=make([]string,0,len(seen))
    for k:=range seen{keys=append(keys,k)}
    sort.Strings(keys)
    result:=make([]string,0,len(keys))
    for _,k:=range keys{result=append(result,seen[k])}
    return result,nil
}

 // Prefer the root of the volume's own drive letter over a mounted-directory
 // alias such as C:\\Mount\\OtherVolume\\. A future disk-pressure probe
 // must NOT confuse the containing C: volume with the mounted NTFS volume.
func representativeMountPath(paths []string)string{
    for _,path:=range paths{
        if len(path)==3 && path[1]==':' && path[2]=='\\'{return path}
    }
    if len(paths)==0{return ""}
    return paths[0]
}
