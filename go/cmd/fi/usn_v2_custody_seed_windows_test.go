// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import(
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

func TestV2NativeSeedNeverMistakesForeignOrRebasedUSNForQuietSource(t *testing.T){
 volume:=records.VolumeIdentity{
  MethodVersion:"ntfs-volume/1",
  VolumeGUID:"\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\",
  VolumeSerial:"3",
 }
 scope,err:=usncapture.VolumeCaptureScopeID(volume)
 if err!=nil{t.Fatal(err)}
 group:=serviceUSNVolumeCapture{
  CaptureScopeID:scope,RepresentativeRoot:"C:\\",
  JournalID:"20",VolumeIdentity:volume,
 }
 state:=records.USNJournalState{
  ObservedAt:"2026-11-29T20:12:00.000000000Z",
  CollectionMethod:"WindowsNTFSUSNJournalV0",
  ScopeID:scope,VolumeIdentity:volume,JournalID:"20",
  FirstUSN:"50",NextUSN:"200",LowestValidUSN:"0",
  MaxUSN:"999999",MaximumSize:"4294967296",AllocationDelta:"1073741824",
 }
 if err:=validateV2NativeSourceJournal(group,state);err!=nil{t.Fatal(err)}
 wrong:=state
 wrong.JournalID="21"
 if err:=validateV2NativeSourceJournal(group,wrong);err==nil{
  t.Fatal("original native custody journal change was accepted")
 }
 wrong=state
 wrong.VolumeIdentity.VolumeSerial="999"
 if err:=validateV2NativeSourceJournal(group,wrong);err==nil{
  t.Fatal("native source volume identity mutation was accepted")
 }
 wrong=state
 wrong.ScopeID="volume-00000000000000000000000000000000"
 if err:=validateV2NativeSourceJournal(group,wrong);err==nil{
  t.Fatal("native source scope mismatch was accepted")
 }
 wrong=state
 wrong.NextUSN="40"
 if err:=validateV2NativeSourceJournal(group,wrong);err==nil{
  t.Fatal("NTFS source cursor moved before FIRST USN but appeared complete")
 }
}

func TestNativeV2SourceSeedRefusesChangedProtectedACLOrFileID(t *testing.T){
 volume:=records.VolumeIdentity{
  MethodVersion:"ntfs-volume/1",
  VolumeGUID:`\\?\Volume{11111111-2222-3333-4444-555555555555}\`,
  VolumeSerial:"3",
 }
 scope,err:=usncapture.VolumeCaptureScopeID(volume)
 if err!=nil{t.Fatal(err)}
 group:=serviceUSNVolumeCapture{
  CaptureScopeID:scope,JournalID:"20",VolumeIdentity:volume,
  RepresentativeRoot:`C:\`,
 }
 seed:=nativeV2Seed{
  Version:"fi-native-v2-source-seed/1",
  CaptureScopeID:scope,JournalID:"20",VolumeIdentity:volume,NextUSN:"100",
  NativeDirectorySnapshot:ficustody.Snapshot{
   Volume:volume,Root:deferredWindowsIdentity("5"),
  },
  ProtectedDACLHashes:[]string{
   strings.Repeat("a",64),strings.Repeat("b",64),
   strings.Repeat("c",64),strings.Repeat("d",64),strings.Repeat("e",64),
  },
 }
 seal:=func(s *nativeV2Seed){
  s.WitnessSHA256=""
  raw,e:=json.Marshal(s)
  if e!=nil{t.Fatal(e)}
  h:=sha256.Sum256(raw)
  s.WitnessSHA256=hex.EncodeToString(h[:])
 }
 seal(&seed)
 if err:=verifyNativeV2SeedEnvelope(seed,group);err!=nil{t.Fatal(err)}
 changed:=seed
 changed.ProtectedDACLHashes=append([]string(nil),seed.ProtectedDACLHashes...)
 changed.ProtectedDACLHashes[0]=strings.Repeat("f",64)
 if err:=verifyNativeV2SeedEnvelope(changed,group);err==nil{
  t.Fatal("modified native protected-ACL hash passed original signed custody seed")
 }
 changed=seed
 changed.NativeDirectorySnapshot.Root=deferredWindowsIdentity("99")
 if err:=verifyNativeV2SeedEnvelope(changed,group);err==nil{
  t.Fatal("FI native protected custody root was substituted")
 }
 changed=seed
 changed.NextUSN="0100"
 seal(&changed)
 if err:=verifyNativeV2SeedEnvelope(changed,group);err==nil{
  t.Fatal("FI source bootstrapped an ambiguous noncanonical original USN")
 }
 changed=seed
 changed.ProtectedDACLHashes=nil
 seal(&changed)
 if err:=verifyNativeV2SeedEnvelope(changed,group);err==nil{
  t.Fatal("FI source missing protected ACL witnesses passed")
 }
 changed=seed
 changed.CaptureScopeID="volume-ffffffffffffffffffffffffffffffff"
 seal(&changed)
 if err:=verifyNativeV2SeedEnvelope(changed,group);err==nil{
  t.Fatal("native seed from another physical source was accepted")
 }
}
