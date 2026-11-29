// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import(
 "errors"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

func TestNativeV2StartupNeverRebasesOriginalUSNAfterRetentionOrJournalReset(t *testing.T){
 store,_,state:=nativeDeferredWindowsSource(t)
 group:=serviceUSNVolumeCapture{
  CaptureScopeID:state.ScopeID,JournalID:state.JournalID,
  VolumeIdentity:state.VolumeIdentity,RepresentativeRoot:`C:\`,
 }
 source:=store.CaptureCursor()
 if err:=verifyV2NativeResumeJournal(group,source,state);err!=nil{
  t.Fatalf("original v2 NTFS source cursor not accepted: %v",err)
 }
 overwritten:=state
 overwritten.FirstUSN="101"
 if err:=verifyV2NativeResumeJournal(group,source,overwritten);
    !errors.Is(err,usncapture.ErrGap){
  t.Fatalf("aged-out source was silently reset: %v",err)
 }
 overwritten=state
 overwritten.LowestValidUSN="101"
 if err:=verifyV2NativeResumeJournal(group,source,overwritten);
    !errors.Is(err,usncapture.ErrGap){
  t.Fatalf("lowest valid journal boundary was ignored: %v",err)
 }
 backwards:=state
 backwards.NextUSN="99"
 if err:=verifyV2NativeResumeJournal(group,source,backwards);
    !errors.Is(err,usncapture.ErrConflict){
  t.Fatalf("source beyond journal head was accepted: %v",err)
 }
 reset:=state
 reset.JournalID="21"
 if err:=verifyV2NativeResumeJournal(group,source,reset);err==nil{
  t.Fatal("original native v2 source accepted a changed journal")
 }
 foreign:=source
 foreign.VolumeIdentity.VolumeSerial="999"
 if err:=verifyV2NativeResumeJournal(group,foreign,state);err==nil{
  t.Fatal("native v2 source recovery accepted foreign NTFS volume identity")
 }
 bad:=source
 bad.NextUSN="00100"
 if err:=verifyV2NativeResumeJournal(group,bad,state);
    !errors.Is(err,usncapture.ErrCorrupt){
  t.Fatalf("ambiguous v2 durable cursor accepted: %v",err)
 }
}
