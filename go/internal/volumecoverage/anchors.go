// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package volumecoverage

import (
    "errors"
    "fmt"
    "strings"
    "sort"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

// ExistingAnchor is previously persisted, independently verified USN source
// identity. Matching a host inventory does NOT verify current journal health.
type ExistingAnchor struct {
    CaptureScopeID string
    VolumeIdentity records.VolumeIdentity
    JournalID string
    OriginalNextUSN string
}
type ActivationDelta struct {
    PreviouslyAnchored []Source
    NeedsExplicitBootstrap []Source
    MissingPreviouslyAnchored []ExistingAnchor
    CoverageGaps []Gap
}

// CompareAnchors is intentionally READ ONLY. It does not create a new source,
// advance a cursor, open a journal, or infer that an old source is still live.
// The bootstrap and health checks MUST separately validate each journal epoch.
func CompareAnchors(plan Plan,anchors []ExistingAnchor)(ActivationDelta,error){
    result:=ActivationDelta{CoverageGaps:append([]Gap(nil),plan.Gaps...)}
    bySource:=make(map[string]Source,len(plan.Sources))
    for _,candidate:=range plan.Sources{
        scope,err:=usncapture.VolumeCaptureScopeID(candidate.VolumeIdentity)
        if err!=nil{return ActivationDelta{},err}
        if candidate.CaptureScopeID!=scope{return ActivationDelta{},errors.New("host plan source identity invalid")}
        if _,ok:=bySource[scope];ok{return ActivationDelta{},fmt.Errorf("duplicate proposed volume owner %s",scope)}
        bySource[scope]=candidate
    }
    old:=make(map[string]ExistingAnchor,len(anchors))
    for _,anchor:=range anchors{
        scope,err:=usncapture.VolumeCaptureScopeID(anchor.VolumeIdentity)
        if err!=nil{return ActivationDelta{},err}
        if scope!=anchor.CaptureScopeID||anchor.JournalID==""||anchor.OriginalNextUSN==""{
            return ActivationDelta{},fmt.Errorf("unproven preexisting volume source anchor %s",anchor.CaptureScopeID)
        }
        if _,found:=old[scope];found{return ActivationDelta{},fmt.Errorf("duplicate preexisting volume source anchor %s",scope)}
        old[scope]=anchor
    }
    for scope,candidate:=range bySource{
        if anchor,found:=old[scope];found{
            if !strings.EqualFold(anchor.VolumeIdentity.VolumeGUID,candidate.VolumeIdentity.VolumeGUID)||
                anchor.VolumeIdentity.MethodVersion!=candidate.VolumeIdentity.MethodVersion||
                anchor.VolumeIdentity.VolumeSerial!=candidate.VolumeIdentity.VolumeSerial{
                return ActivationDelta{},fmt.Errorf("volume source %s changed identity since original anchor",scope)
            }
            result.PreviouslyAnchored=append(result.PreviouslyAnchored,candidate)
        }else{
            result.NeedsExplicitBootstrap=append(result.NeedsExplicitBootstrap,candidate)
        }
    }
    for scope,anchor:=range old{
        if _,found:=bySource[scope];!found{
            result.MissingPreviouslyAnchored=append(result.MissingPreviouslyAnchored,anchor)
        }
    }
    sort.Slice(result.PreviouslyAnchored,func(i,j int)bool{return result.PreviouslyAnchored[i].CaptureScopeID<result.PreviouslyAnchored[j].CaptureScopeID})
    sort.Slice(result.NeedsExplicitBootstrap,func(i,j int)bool{return result.NeedsExplicitBootstrap[i].CaptureScopeID<result.NeedsExplicitBootstrap[j].CaptureScopeID})
    sort.Slice(result.MissingPreviouslyAnchored,func(i,j int)bool{return result.MissingPreviouslyAnchored[i].CaptureScopeID<result.MissingPreviouslyAnchored[j].CaptureScopeID})
    return result,nil
}
