// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import(
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "reflect"
 "strings"
 "strconv"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/usn"
)

// nativeV2Seed is a READ-ONLY preflight result. It is not a committed source
// cursor and cannot authorize a running collector until the exact journal
// boundary, protected DACL, inventory and queue seed are sealed together.
type nativeV2Seed struct{
 Version string `json:"version"`
 CaptureScopeID string `json:"capture_scope_id"`
 JournalID string `json:"journal_id"`
 NextUSN string `json:"next_usn"`
 VolumeIdentity records.VolumeIdentity `json:"volume_identity"`
 NativeDirectorySnapshot ficustody.Snapshot `json:"native_directory_snapshot"`
 ProtectedDACLHashes []string `json:"protected_dacl_hashes"`
 WitnessSHA256 string `json:"witness_sha256"`
}

// inspectNativeV2CustodySourceSeed proves protected FILE_ID and DACL
// identity on an active NTFS host. It chooses the USN boundary AFTER the
// bounded native inspection; it never claims earlier USNs were monitored.
// The caller must persist that exact seed and cannot rebase it at recovery.
// no present-day reseed can recover a lost original USN interval.
func inspectNativeV2CustodySourceSeed(
 ctx context.Context,value config.Config,
 group serviceUSNVolumeCapture,query captureQuery,
)(nativeV2Seed,error){
 if ctx==nil||query==nil||value.Collector.USNMode!="volume-source-v1"{
  return nativeV2Seed{},errors.New("FI native first-release seed requires explicit source mode, journal reader and context")
 }
 nativeGUID,err:=usn.VerifyFirstReleaseCustodyWriterVolume(value)
 if err!=nil{return nativeV2Seed{},err}
 if !strings.EqualFold(group.VolumeIdentity.VolumeGUID,nativeGUID){
  return nativeV2Seed{},errors.New("FI native source v2 custody seed is not on the exact FI writer NTFS volume")
 }
 if group.CaptureScopeID==""||group.JournalID==""||group.RepresentativeRoot==""{
  return nativeV2Seed{},errors.New("FI native source v2 inventory group incomplete")
 }
 writerSID,err:=ficustody.CurrentWriterTokenSID()
 if err!=nil{return nativeV2Seed{},err}
 before,err:=query(ctx,group.CaptureScopeID,group.RepresentativeRoot)
 if err!=nil{return nativeV2Seed{},err}
 if err:=records.ValidateUSNJournalState(before);err!=nil{return nativeV2Seed{},err}
 if err:=validateV2NativeSourceJournal(group,before);err!=nil{return nativeV2Seed{},err}
 paths:=[]string{
  value.Storage.CustodyRoot,value.Storage.USNCaptureDir,
  value.Storage.SpoolDir,value.Storage.StageDir,value.Storage.StateDir,
 }
 hashes:=make([]string,0,len(paths))
 for _,path:=range paths{
  if err:=ctx.Err();err!=nil{return nativeV2Seed{},err}
  _,digest,err:=ficustody.InspectExclusiveCustodyACL(path,writerSID)
  if err!=nil{return nativeV2Seed{},fmt.Errorf("FI custody protected native ACL %q: %w",path,err)}
  hashes=append(hashes,digest)
 }
 scan,err:=ficustody.InspectNativeCustodyDirectories(ctx,value.Storage.CustodyRoot,1024)
 if err!=nil{return nativeV2Seed{},err}
 if scan.Snapshot.Volume!=group.VolumeIdentity{
  return nativeV2Seed{},errors.New("FI custody native FILE_ID scan switched NTFS volume")
 }
 for i,path:=range paths{
  if err:=ctx.Err();err!=nil{return nativeV2Seed{},err}
  _,digest,err:=ficustody.InspectExclusiveCustodyACL(path,writerSID)
  if err!=nil||digest!=hashes[i]{
   return nativeV2Seed{},fmt.Errorf("FI custody protected ACL changed during source seed at %q: %v",path,err)
  }
 }
 after,err:=query(ctx,group.CaptureScopeID,group.RepresentativeRoot)
 if err!=nil{return nativeV2Seed{},err}
 if err:=records.ValidateUSNJournalState(after);err!=nil{return nativeV2Seed{},err}
 if err:=validateV2NativeSourceJournal(group,after);err!=nil{return nativeV2Seed{},err}
 if err:=verifyBootstrapJournalRetainsUSN(group,before.NextUSN,after);err!=nil{
  return nativeV2Seed{},fmt.Errorf("FI native custody inspection lost its journal continuity: %w",err)
 }
 seed:=nativeV2Seed{
  Version:"fi-native-source-seed/1",
  CaptureScopeID:before.ScopeID,JournalID:before.JournalID,
  NextUSN:after.NextUSN,VolumeIdentity:after.VolumeIdentity,
  NativeDirectorySnapshot:scan.Snapshot,
  ProtectedDACLHashes:hashes,
 }
 sealed,err:=json.Marshal(seed)
 if err!=nil{return nativeV2Seed{},err}
 sha:=sha256.Sum256(sealed)
 seed.WitnessSHA256=hex.EncodeToString(sha[:])
 return seed,nil
}

// This identity check is deliberately separate from the Windows native
// scanner, so malformed/bogus journal fixtures are rejected by exact tests.
func validateV2NativeSourceJournal(group serviceUSNVolumeCapture,
 state records.USNJournalState)error{
 if err:=records.ValidateUSNJournalState(state);err!=nil{return err}
 if state.ScopeID!=group.CaptureScopeID||state.JournalID!=group.JournalID||
    !reflect.DeepEqual(state.VolumeIdentity,group.VolumeIdentity){
  return errors.New("FI custody native seed did not observe the exact inventoried NTFS journal")
 }
 first,err:=strconv.ParseUint(state.FirstUSN,10,64)
 if err!=nil{return err}
 next,err:=strconv.ParseUint(state.NextUSN,10,64)
 if err!=nil{return err}
 low,err:=strconv.ParseUint(state.LowestValidUSN,10,64)
 if err!=nil{return err}
 if first>next||(low!=0&&low>next){
  return errors.New("FI custody native seed journal interval is internally inconsistent")
 }
 return nil
}

// verifyNativeV2SeedEnvelope is the pure, cross-process witness check.
// A stored bootstrap seed cannot authorize FI custody omission merely
// because its JSON parses and the protected directory still exists.
func verifyNativeV2SeedEnvelope(seed nativeV2Seed,group serviceUSNVolumeCapture)error{
 if seed.Version!="fi-native-source-seed/1"||
    seed.CaptureScopeID!=group.CaptureScopeID||
    seed.JournalID!=group.JournalID||
    seed.VolumeIdentity!=group.VolumeIdentity||
    seed.NativeDirectorySnapshot.Volume!=group.VolumeIdentity{
  return errors.New("FI native first-release seed source version, volume or journal drift")
 }
 if err:=records.ValidateNTFSObjectIdentity(seed.NativeDirectorySnapshot.Root);err!=nil{
  return fmt.Errorf("FI native first-release initial protected custody root identity: %w",err)
 }
 if seed.NextUSN==""{
  return errors.New("FI native first-release seed has no exact original USN head")
 }
 cursor,err:=strconv.ParseUint(seed.NextUSN,10,64)
 if err!=nil||strconv.FormatUint(cursor,10)!=seed.NextUSN{
  return errors.New("FI native first-release seed original NextUSN not canonical")
 }
 if len(seed.ProtectedDACLHashes)!=5{
  return errors.New("FI native first-release seed missing one of five protected custody ACL witnesses")
 }
 for i,digest:=range seed.ProtectedDACLHashes{
  raw,e:=hex.DecodeString(digest)
  if e!=nil||len(raw)!=32||hex.EncodeToString(raw)!=digest{
   return fmt.Errorf("FI native first-release seed protected ACL[%d] hash invalid",i)
  }
 }
 observed:=seed.WitnessSHA256
 seed.WitnessSHA256=""
 sealed,err:=json.Marshal(seed)
 if err!=nil{return err}
 sha:=sha256.Sum256(sealed)
 if observed!=hex.EncodeToString(sha[:]){
  return errors.New("FI native first-release source seed has changed since original witness signing")
 }
 return nil
}
