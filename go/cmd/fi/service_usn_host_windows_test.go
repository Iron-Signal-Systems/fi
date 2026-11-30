// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
 "context"
 "encoding/json"
 "errors"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/volumecoverage"
)

func testHostVolumePlan(t *testing.T)volumecoverage.Plan{
 t.Helper()
 plan,err:=volumecoverage.Build([]volumecoverage.DiscoveredVolume{
  {Identity:records.VolumeIdentity{MethodVersion:"ntfs-volume/1",
   VolumeGUID:`\\?\Volume{11111111-2222-3333-4444-555555555555}\`,VolumeSerial:"1"},
   FileSystem:"NTFS",Local:true,MountPaths:[]string{`C:\`}},
  {Identity:records.VolumeIdentity{MethodVersion:"ntfs-volume/1",
   VolumeGUID:`\\?\Volume{11111111-2222-3333-4444-666666666666}\`,VolumeSerial:"2"},
   FileSystem:"NTFS",Local:true,MountPaths:[]string{`G:\`}},
 })
 if err!=nil{t.Fatal(err)}
 return plan
}

func TestHostSourceIncludesOrdinaryCVolumeWithoutGovernedRoot(t *testing.T){
 plan:=testHostVolumePlan(t)
 query:=func(_ context.Context,scope,root string)(records.USNJournalState,error){
  var volume records.VolumeIdentity
  for _,v:=range plan.Sources{
   if strings.EqualFold(root,v.RepresentativeRoot)||
      root==`G:\FI-Test`&&v.RepresentativeRoot==`G:\` {
    volume=v.VolumeIdentity
    break
   }
  }
  if volume.VolumeGUID==""{return records.USNJournalState{},errors.New("unknown native source")}
  result:=testVolumeJournal(scope,volume.VolumeSerial)
  result.VolumeIdentity=volume
  return result,nil
 }
 discover:=func(context.Context)(volumecoverage.Plan,error){return plan,nil}
 groups,gaps,err:=resolveServiceHostVolumeCaptures(context.Background(),
  []string{`G:\FI-Test`},query,discover)
 if err!=nil||len(gaps)!=0||len(groups)!=2{
  t.Fatalf("all-volume resolution returned %+v gaps=%+v err=%v",groups,gaps,err)
 }
 gotC,gotG:=false,false
 for _,v:=range groups{
  if v.RepresentativeRoot==`C:\`{
   gotC=true
   if len(v.GovernedRoots)!=0{t.Fatal("ordinary system NTFS volume got false governed policy")}
  }
  if v.RepresentativeRoot==`G:\`{
   gotG=true
   if len(v.GovernedRoots)!=1||v.GovernedRoots[0]!=`G:\FI-Test`{
    t.Fatal("governed-root source projection missing")
   }
  }
 }
 if !gotC||!gotG{t.Fatal("unconfigured C: or governed G: native USN source was omitted")}
}
func TestHostSourceFailsClosedForUnprovableNativeJournal(t *testing.T){
 plan:=testHostVolumePlan(t)
 discover:=func(context.Context)(volumecoverage.Plan,error){return plan,nil}
 bad:=func(_ context.Context,scope,root string)(records.USNJournalState,error){
  state:=testVolumeJournal(scope,"1")
  state.VolumeIdentity=plan.Sources[0].VolumeIdentity
  if root==plan.Sources[1].RepresentativeRoot{return records.USNJournalState{},errors.New("journal absent")}
  return state,nil
 }
 if _,_,err:=resolveServiceHostVolumeCaptures(context.Background(),nil,bad,discover);err==nil{
  t.Fatal("one failed NTFS volume was silently dropped from raw source plan")
 }
}
func TestHostSourceRejectsUninventoriedGovernedRoot(t *testing.T){
 plan:=testHostVolumePlan(t)
 discover:=func(context.Context)(volumecoverage.Plan,error){return plan,nil}
 query:=func(_ context.Context,scope,root string)(records.USNJournalState,error){
  state:=testVolumeJournal(scope,"1")
  state.VolumeIdentity=plan.Sources[0].VolumeIdentity
  if root==plan.Sources[1].RepresentativeRoot{
   state.VolumeIdentity=plan.Sources[1].VolumeIdentity
  } else if root==`Z:\OutOfScope`{
   state.VolumeIdentity.VolumeGUID=`\\?\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\`
   state.VolumeIdentity.VolumeSerial="3"
  }
  return state,nil
 }
 if _,_,err:=resolveServiceHostVolumeCaptures(context.Background(),
  []string{`Z:\OutOfScope`},query,discover);err==nil{
  t.Fatal("governed root adopted by source not in host inventory")
 }
}

func TestV2HostSourceIncludesCustodyVolumeWithNativeSourceOwner(t *testing.T){
    plan:=testHostVolumePlan(t)
    custody:=plan.Sources[0].VolumeIdentity.VolumeGUID
    got,err:=applyServiceHostCustodyPolicy(plan,"volume-source-v1",custody)
    if err!=nil{t.Fatal(err)}
    if len(got.Sources)!=2||len(got.Gaps)!=0{
        t.Fatalf("v2 excluded the C: FI custody volume or invented a gap: %+v",got)
    }
    if _,err:=applyServiceHostCustodyPolicy(plan,"volume-source-v1",
        `\\?\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\`);err==nil{
        t.Fatal("v2 accepted FI custody volume without native NTFS source anchor")
    }
}


func TestHostNTFSSourcesContinueWithPersistedPartialCoverage(t *testing.T) {
	plan := testHostVolumePlan(t)
	plan.Gaps = []volumecoverage.Gap{
		{NativeVolumeName:"FAT32-vol",Code:"NonNTFSVolume",
			Detail:"filesystem=FAT32; unsupported for NTFS/USN collection"},
		{NativeVolumeName:"unmounted-NTFS-vol",Code:"UnMountedNTFSVolume",
			Detail:"local NTFS volume has no proven accessible mount path"},
		{NativeVolumeName:"optical-drive",Code:"VolumeDiscoveryFailed",
			Detail:"GetDriveTypeW source drive type 5 cannot be proven local"},
	}
	discover:=func(context.Context)(volumecoverage.Plan,error){return plan,nil}
	query:=func(_ context.Context,scope,root string)(records.USNJournalState,error){
		for _,source:=range plan.Sources {
			if source.RepresentativeRoot==root || root==`G:\FI-Test` && source.RepresentativeRoot==`G:\` {
				state:=testVolumeJournal(scope,source.VolumeIdentity.VolumeSerial)
				state.VolumeIdentity=source.VolumeIdentity
				return state,nil
			}
		}
		return records.USNJournalState{},errors.New("uninventoried source")
	}
	groups,gaps,err:=resolveServiceHostVolumeCaptures(context.Background(),[]string{`G:\FI-Test`},query,discover)
	if err!=nil || len(groups)!=2 || len(gaps)!=3 {
		t.Fatalf("verified NTFS sources or partial gap inventory lost: groups=%+v gaps=%+v err=%v",groups,gaps,err)
	}
	stateDir:=t.TempDir()
	if err:=appendHostVolumeCoverageGaps(gaps,func(r serviceRuntimeRecord)error{
		return appendServiceRuntimeRecordAt(stateDir,r)
	});err!=nil {
		t.Fatal(err)
	}
	data,err:=os.ReadFile(filepath.Join(stateDir,serviceRuntimeLogName))
	if err!=nil{t.Fatal(err)}
	lines:=strings.Split(strings.TrimSpace(string(data)),"\n")
	if len(lines)!=len(gaps){t.Fatalf("partial coverage not fully retained: got %d want %d",len(lines),len(gaps))}
	for i,line:=range lines {
		var record serviceRuntimeRecord
		if err:=json.Unmarshal([]byte(line),&record);err!=nil{t.Fatal(err)}
		if record.RecordKind!="HostVolumeCoverageGap" ||
			record.Outcome!=serviceOutcomePartial ||
			record.ScopeID!=gaps[i].NativeVolumeName ||
			record.Error!=gaps[i].Code+": "+gaps[i].Detail {
			t.Fatalf("FI concealed/invented partial coverage: %+v",record)
		}
	}
}

func TestHostPartialCoverageCannotActivateWithoutDurableGapRecord(t *testing.T) {
	gaps:=[]volumecoverage.Gap{
		{NativeVolumeName:"unmounted-NTFS-vol",Code:"UnMountedNTFSVolume",Detail:"no mount path"},
	}
	failed:=false
	err:=appendHostVolumeCoverageGaps(gaps,func(serviceRuntimeRecord)error{
		failed=true
		return errors.New("custody write failed")
	})
	if !failed || err==nil || !strings.Contains(err.Error(),"custody write failed"){
		t.Fatalf("source was permitted to activate without durable gap evidence: %v",err)
	}
	if err:=appendHostVolumeCoverageGaps(gaps,nil);err==nil{
		t.Fatal("missing durable reporting callback accepted")
	}
	if err:=appendHostVolumeCoverageGaps([]volumecoverage.Gap{{Code:"VolumeDiscoveryFailed"}},func(serviceRuntimeRecord)error{return nil});err==nil{
		t.Fatal("unreportable native volume coverage gap accepted")
	}
}
