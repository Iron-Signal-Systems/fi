// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import(
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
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
