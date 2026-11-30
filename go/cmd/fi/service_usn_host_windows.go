// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
 "context"
 "errors"
 "fmt"
 "reflect"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
 "github.com/Iron-Signal-Systems/fi/go/internal/volumecoverage"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/usn"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/volumeinventory"
)

type nativeHostVolumeSourcePlan func(context.Context)(volumecoverage.Plan,error)

func discoverServiceHostVolumePlan(ctx context.Context)(volumecoverage.Plan,error){
 current,_,err:=config.LoadDefault()
 if err!=nil{return volumecoverage.Plan{},err}
 return discoverServiceHostVolumePlanWithConfig(ctx,current)
}

func discoverServiceHostVolumePlanWithConfig(
 ctx context.Context,current config.Config,
)(volumecoverage.Plan,error){
 // Read-only native inventory is separate from activation. A single
 // immutable configuration snapshot must govern both discovery and the
 // first-release physical source routing decision.
 custody,err:=discoveryCustodyVolume(current)
 if err!=nil{return volumecoverage.Plan{},fmt.Errorf("FI read-only source custody discovery preflight: %w",err)}
 inventory,err:=volumeinventory.Discover(ctx)
 if err!=nil{return volumecoverage.Plan{},err}
 plan,err:=volumecoverage.Build(inventory)
 if err!=nil{return volumecoverage.Plan{},err}
 return applyServiceHostCustodyPolicy(plan,current.Collector.USNMode,custody)
}

// Discovery is not authority to open queues, mutate an NTFS journal, or
// activate FICollector. FI v1 deliberately includes the C: custody disk
// in the inventory, while the distinct installer/service preflight stays
// closed pending native FILE_ID/DACL and sender acceptance.
func discoveryCustodyVolume(value config.Config)(string,error){
 switch value.Collector.USNMode{
 case "volume-source-v1":
  return usn.VerifyFirstReleaseCustodyWriterVolume(value)
 default:
  return "",errors.New("FI host source discovery needs explicit reviewed source mode")
 }
}

// First-release FI v1 includes the custody NTFS volume as a physical source.
// A native directory identity and protected ACL must still authorize each
// independently attested FI-only exclusion; discovery never grants it.
func applyServiceHostCustodyPolicy(plan volumecoverage.Plan,mode,custody string)(volumecoverage.Plan,error){
 if mode!="volume-source-v1"||custody==""{
  return volumecoverage.Plan{},errors.New("FI first-release custody plan requires exact verified NTFS volume")
 }
 found:=false
 for _,source:=range plan.Sources{
  if strings.EqualFold(source.VolumeIdentity.VolumeGUID,custody){
   found=true
   break
  }
 }
 if !found{
  return volumecoverage.Plan{},errors.New("FI first-release custody root volume is not in the authoritative NTFS source inventory")
 }
 return plan,nil
}

// The raw source authority is the physical host NTFS inventory, not governed
// root configuration. Every discovered local NTFS volume gets a source owner.
// Configured governed roots are optional DOWNSTREAM scopes on that source.
func resolveServiceHostVolumeCaptures(ctx context.Context,governed []string,
 query captureQuery,discover nativeHostVolumeSourcePlan,
)([]serviceUSNVolumeCapture,[]volumecoverage.Gap,error){
 if ctx==nil||query==nil||discover==nil {
  return nil,nil,errors.New("native source discovery and journal query required")
 }
 plan,err:=discover(ctx)
 if err!=nil{return nil,nil,fmt.Errorf("authoritative host volume discovery: %w",err)}
 if len(plan.Sources)==0{
  return nil,plan.Gaps,errors.New("no local NTFS source volumes; no fabricated host coverage")
 }
 result:=make([]serviceUSNVolumeCapture,0,len(plan.Sources))
 byScope:=make(map[string]int,len(plan.Sources))
 for _,source:=range plan.Sources {
  if err:=ctx.Err();err!=nil{return nil,nil,err}
  scope,err:=usncapture.VolumeCaptureScopeID(source.VolumeIdentity)
  if err!=nil||scope!=source.CaptureScopeID{
   return nil,nil,fmt.Errorf("host source %q identity no longer valid: %v",source.CaptureScopeID,err)
  }
  state,err:=query(ctx,scope,source.RepresentativeRoot)
  if err!=nil{
   return nil,nil,fmt.Errorf("local NTFS volume %s original USN journal unavailable: %w",scope,err)
  }
  if err:=records.ValidateUSNJournalState(state);err!=nil{return nil,nil,err}
  if state.ScopeID!=scope||!reflect.DeepEqual(state.VolumeIdentity,source.VolumeIdentity){
   return nil,nil,fmt.Errorf("%w: discovered NTFS volume identity/journal query conflict on %s",usncapture.ErrConflict,scope)
  }
  if _,exists:=byScope[scope];exists{
   return nil,nil,fmt.Errorf("%w: multiple source owners for NTFS volume %s",usncapture.ErrConflict,scope)
  }
  byScope[scope]=len(result)
  result=append(result,serviceUSNVolumeCapture{
   CaptureScopeID:scope,RepresentativeRoot:source.RepresentativeRoot,
   JournalID:state.JournalID,VolumeIdentity:source.VolumeIdentity,
   GovernedRoots:[]string{},
  })
 }
 seenRoot:=make(map[string]bool,len(governed))
 for _,root:=range governed {
  if err:=ctx.Err();err!=nil{return nil,nil,err}
  scope:=configuredScopeID(root)
  if root==""||scope==""||seenRoot[scope]{
   return nil,nil,errors.New("empty or duplicate configured governed root")
  }
  seenRoot[scope]=true
  current,err:=query(ctx,scope,root)
  if err!=nil{return nil,nil,fmt.Errorf("governed root %q journal cannot be proven: %w",root,err)}
  if err:=records.ValidateUSNJournalState(current);err!=nil{return nil,nil,err}
  if current.ScopeID!=scope{return nil,nil,errors.New("governed root journal query lost scope")}
  volumeScope,err:=usncapture.VolumeCaptureScopeID(current.VolumeIdentity)
  if err!=nil{return nil,nil,err}
  index,ok:=byScope[volumeScope]
  if !ok{return nil,nil,fmt.Errorf("governed root %q lies on a volume not proven by local NTFS inventory",root)}
  if result[index].JournalID!=current.JournalID ||
    !reflect.DeepEqual(result[index].VolumeIdentity,current.VolumeIdentity){
   return nil,nil,fmt.Errorf("%w: governed root journal/identity differs from physical source",usncapture.ErrConflict)
  }
  result[index].GovernedRoots=append(result[index].GovernedRoots,root)
 }
 return result,plan.Gaps,nil
}

// Production resolution does not silently discard unmounted/non-NTFS volumes.
// Coverage gaps must be durably reported to the operator independently of
// source capture. This function returns them alongside the active source set.
func discoverLiveHostUSNSourceGroups(ctx context.Context,governed []string)(
 []serviceUSNVolumeCapture,[]volumecoverage.Gap,error,
){
 value,_,err:=config.LoadDefault()
 if err!=nil{return nil,nil,err}
 groups,gaps,err:=resolveServiceHostVolumeCaptures(ctx,governed,usn.QueryJournal,
  func(ctx context.Context)(volumecoverage.Plan,error){
   return discoverServiceHostVolumePlanWithConfig(ctx,value)
  })
 if err!=nil{return nil,gaps,err}
 // Stage the first-release single-custody-root source policy at the
 // read-only discovery boundary. This proves C: remains a physical source
 // rather than an implicit gap and G: remains unfiltered. It is NOT a
 // grant to start capture or omit FI-owned records.
 if value.Collector.USNMode=="volume-source-v1"{
  custody,err:=usn.VerifyFirstReleaseCustodyWriterVolume(value)
  if err!=nil{return nil,gaps,err}
  if _,err:=planFirstReleasePhysicalSources(groups,custody);err!=nil{
   return nil,gaps,fmt.Errorf("FI first-release physical source routing: %w",err)
  }
 }
 return groups,gaps,nil
}


// appendHostVolumeCoverageGaps preserves the distinction between verified
// source coverage and known unsupported or inaccessible host volumes. It
// never fabricates an NTFS source. A failed durable report is fatal before
// source activation; a successfully reported gap is NOT a reason to disable
// capture of unrelated, independently verified host NTFS sources.
func appendHostVolumeCoverageGaps(gaps []volumecoverage.Gap, appendRecord serviceAppendRecordFunc) error {
	if appendRecord == nil {
		return errors.New("FI native host volume coverage requires durable reporting authority")
	}
	for _,gap := range gaps {
		if strings.TrimSpace(gap.NativeVolumeName)=="" ||
			strings.TrimSpace(gap.Code)=="" ||
			strings.TrimSpace(gap.Detail)=="" {
			return errors.New("FI native host inventory has an unreportable coverage gap")
		}
		if err:=appendRecord(serviceRuntimeRecord{
			Version:serviceRuntimeVersion,
			RecordKind:"HostVolumeCoverageGap",
			ObservedAt:serviceNow(),
			ScopeID:gap.NativeVolumeName,
			Outcome:serviceOutcomePartial,
			Error:gap.Code+": "+gap.Detail,
		});err!=nil {
			return fmt.Errorf("persist FI host volume coverage gap %s: %w",gap.NativeVolumeName,err)
		}
	}
	return nil
}
