// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
    "errors"
    "fmt"
    "strconv"
    "strings"

    "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

// This is a v1 *routing plan*, NOT an activation or exclusion grant.
// The custody-volume worker may omit FI-owned USN records ONLY after the
// native protected FILE_ID/DACL seed, original cursor and custody snapshot
// are durably proven. All other physical NTFS volumes must be unfiltered.
const (
    firstReleaseUnfilteredSource = "unfiltered-original-usn"
    firstReleaseCustodyNeedsProof = "protected-custody-native-proof-required"
)

type firstReleasePhysicalSourcePlan struct {
    ScopeID string
    JournalID string
    SourceKind string
}

// planFirstReleasePhysicalSources is deterministic and does not inspect,
// mutate, or claim a live NTFS journal. The caller supplies an independently
// kernel-resolved custody GUID and an independently inventoried source set.
// A missing custody volume, duplicate source, or unproven journal is a hard
// failure, not an implicit downgrade to the old dedicated-volume topology.
func planFirstReleasePhysicalSources(
    groups []serviceUSNVolumeCapture,custodyVolumeGUID string,
)([]firstReleasePhysicalSourcePlan,error){
    if len(groups)==0||custodyVolumeGUID==""{
        return nil,errors.New("FI v1 physical source set and custody volume must be explicit")
    }
    custodyVolumeGUID=strings.ToLower(custodyVolumeGUID)
    if !strings.HasPrefix(custodyVolumeGUID,`\\?\volume{`)||
        !strings.HasSuffix(custodyVolumeGUID,`}\`){
        return nil,errors.New("FI v1 custody volume needs a native NTFS volume GUID")
    }
    seen:=make(map[string]struct{},len(groups))
    result:=make([]firstReleasePhysicalSourcePlan,0,len(groups))
    custodyMatches:=0
    for _,group:=range groups{
        derived,err:=usncapture.VolumeCaptureScopeID(group.VolumeIdentity)
        if err!=nil||group.CaptureScopeID!=derived||group.RepresentativeRoot==""{
            return nil,fmt.Errorf("FI v1 unproven physical source scope: %w",usncapture.ErrConflict)
        }
        journal,err:=strconv.ParseUint(group.JournalID,10,64)
        if err!=nil||strconv.FormatUint(journal,10)!=group.JournalID{
            return nil,fmt.Errorf("FI v1 noncanonical physical journal identity: %w",usncapture.ErrConflict)
        }
        if _,duplicate:=seen[group.CaptureScopeID];duplicate{
            return nil,fmt.Errorf("FI v1 duplicate native source owner: %w",usncapture.ErrConflict)
        }
        seen[group.CaptureScopeID]=struct{}{}
        kind:=firstReleaseUnfilteredSource
        if strings.EqualFold(group.VolumeIdentity.VolumeGUID,custodyVolumeGUID){
            custodyMatches++
            kind=firstReleaseCustodyNeedsProof
        }
        result=append(result,firstReleasePhysicalSourcePlan{
            ScopeID:group.CaptureScopeID,
            JournalID:group.JournalID,
            SourceKind:kind,
        })
    }
    if custodyMatches!=1{
        return nil,fmt.Errorf("FI v1 custody volume has %d matching physical NTFS owners; expected one: %w",custodyMatches,usncapture.ErrConflict)
    }
    return result,nil
}
