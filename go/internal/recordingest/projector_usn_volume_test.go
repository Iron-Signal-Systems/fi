// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
 "strings"
 "testing"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

func testOriginalVolumeSourceHeader(t *testing.T)usnVolumeHeaderPayload{
 t.Helper()
 p:=testUSNScopedCapturePayload()
 return usnVolumeHeaderPayload{
  Version:usnOriginalVolumeVersion,ObservedAt:p.CapturedAt,
  CollectionMethod:records.WindowsUSNCollectionMethod,
  CaptureScopeID:p.CaptureScopeID,JournalID:p.JournalID,
  VolumeIdentity:p.VolumeIdentity,StartUSN:p.StartUSN,NextUSN:p.NextUSN,
  SourceBatchSHA256:p.SourceBatchSHA256,SourceRecordCount:len(p.Included),
 }
}
func TestOriginalUSNVolumeHeaderRejectsUnverifiableSourceIdentity(t *testing.T){
 p:=testOriginalVolumeSourceHeader(t)
 if err:=validateUSNVolumeHeader(p.CaptureScopeID,p);err!=nil{t.Fatal(err)}
 altered:=p
 altered.SourceRecordCount=-1
 if err:=validateUSNVolumeHeader(altered.CaptureScopeID,altered);err==nil{
  t.Fatal("negative original event count accepted")
 }
 altered=p
 altered.CaptureScopeID="volume-"+strings.Repeat("a",32)
 if err:=validateUSNVolumeHeader(altered.CaptureScopeID,altered);err==nil{
  t.Fatal("original source bound to wrong physical NTFS volume")
 }
 altered=p
 altered.NextUSN=altered.StartUSN
 if err:=validateUSNVolumeHeader(altered.CaptureScopeID,altered);err==nil{
  t.Fatal("nonadvancing original USN source interval accepted")
 }
}
func TestOriginalUSNChangeOrdinalAndSourceEvidenceAreStrict(t *testing.T){
 capture:=testUSNScopedCapturePayload()
 header:=testOriginalVolumeSourceHeader(t)
 if len(capture.Included)==0{t.Fatal("USN original fixture has no events")}
 item:=usnVolumeChangePayload{
  Version:usnOriginalVolumeVersion,CaptureScopeID:header.CaptureScopeID,
  JournalID:header.JournalID,StartUSN:header.StartUSN,NextUSN:header.NextUSN,
  SourceBatchSHA256:header.SourceBatchSHA256,SourceRecordCount:header.SourceRecordCount,
  RecordOrdinal:0,Change:capture.Included[0].Source,
 }
 if err:=validateUSNVolumeChange(header.CaptureScopeID,item);err!=nil{t.Fatal(err)}
 changed:=item
 changed.RecordOrdinal=item.SourceRecordCount
 if err:=validateUSNVolumeChange(header.CaptureScopeID,changed);err==nil{
  t.Fatal("record ordinal outside signed original source accepted")
 }
 changed=item
 changed.Change.USN=header.NextUSN
 if err:=validateUSNVolumeChange(header.CaptureScopeID,changed);err==nil{
  t.Fatal("USN event outside capture interval accepted")
 }
 changed=item
 changed.Change.FileNameUTF16LEBase64URL="INVALID?"
 if err:=validateUSNVolumeChange(header.CaptureScopeID,changed);err==nil{
  t.Fatal("corrupted original UTF16 name accepted")
 }
}
func TestC1FullVolumeUSNAndServerBaselineP5P6KindParity(t *testing.T){
 for _,kind:=range []string{"USNVolumeHeader","USNVolumeChange",
  "ServerBaselineObservation","ServerBaselineCollectionError"}{
  t.Run(kind,func(t *testing.T){
   if _,ok:=supportedRecordKinds[kind];!ok{t.Fatal("unreviewed source kind accepted by no router")}
   if !backlogTypedKindAllowed(kind){t.Fatal("new source evidence absent from typed C1 gate")}
   family,err:=privateFamilyForRecordKind(kind)
   if err!=nil{t.Fatal(err)}
   p6,err:=privateP6KindFamily(kind)
   if err!=nil{t.Fatal(err)}
   if kind=="USNVolumeHeader"||kind=="USNVolumeChange"{
    if family!=privateFamilyUSN||p6!=privateP6USN{
     t.Fatalf("original USN event bypassed ordered dependency family: %d %d",family,p6)
    }
   }else if family!=privateFamilyOther||p6!=privateP6Other{
    t.Fatalf("server baseline was conflated with governed or USN records: %d %d",family,p6)
   }
  })
 }
 _=time.Now // keep fixture-independent time imports intentional if tests expand
}
