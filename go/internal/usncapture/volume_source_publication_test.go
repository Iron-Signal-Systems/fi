// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package usncapture

import (
 "bytes"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func publishedRawSourceTest(t *testing.T,seg Segment,projections []ScopedProjection,
 omitHeader bool,skipOrdinal int,duplicateOrdinal int,mutateOrdinal int)[]spool.FinalizedBatch{
 t.Helper()
 dir:=filepath.Join(t.TempDir(),"spool")
 writer,err:=spool.NewWriter(dir,spool.DefaultBatchSize,spool.CollectorIdentity{
  ExecutablePath:"FI-raw-source-test",ExecutableSHA256:strings.Repeat("a",64),
 })
 if err!=nil{t.Fatal(err)}
 header,err:=OriginalVolumeHeader(seg)
 if err!=nil{t.Fatal(err)}
 if !omitHeader{
  if err:=writer.Append("USNVolumeHeader",header.CaptureScopeID,header);err!=nil{t.Fatal(err)}
 }
 for index,change:=range seg.Batch.Records{
  if index==skipOrdinal{continue}
  event:=OriginalVolumeChangeAt(header,index,change)
  if index==mutateOrdinal{event.Change.ReasonRaw="999"}
  if err:=writer.Append("USNVolumeChange",header.CaptureScopeID,event);err!=nil{t.Fatal(err)}
  if index==duplicateOrdinal{
   if err:=writer.Append("USNVolumeChange",header.CaptureScopeID,event);err!=nil{t.Fatal(err)}
  }
 }
 for _,p:=range projections{
  if err:=writer.Append("USNScopedCapture",p.GovernedScopeID,p);err!=nil{t.Fatal(err)}
 }
 if err:=writer.Close();err!=nil{t.Fatal(err)}
 return writer.FinalizedBatches()
}
func TestUnfilteredOriginalUSNEventsRequiredForSourceCursor(t *testing.T){
 seg:=exampleScopedSegment(t)
 p:=onePublishedScopedSource(t)
 // Both test examples are based on independently generated source timestamps;
 // derive projection from the SAME exact original raw segment instead.
 selection:=ScopeSelection{Total:len(seg.Batch.Records),
  Unresolved:len(seg.Batch.Records)}
 for _,event:=range seg.Batch.Records{
  selection.Included=append(selection.Included,ScopedChange{Source:event,Class:ScopeUnresolved})
 }
 var err error
 p,err=BuildScopedProjection(seg,"root-test",scopeTestIdentity("1"),selection)
 if err!=nil{t.Fatal(err)}
 full:=publishedRawSourceTest(t,seg,[]ScopedProjection{p},false,-1,-1,-1)
 proof,err:=VerifyVolumeSourcePublication(seg,[]ScopedProjection{p},full)
 if err!=nil||!proof.volumeRawVerified||
  !strings.HasPrefix(proof.Receipt(),volumeProofPrefix){
  t.Fatalf("full raw original USN custody was not verified: %+v %v",proof,err)
 }
 if validVolumeSpoolProof(proof.Receipt())!=true{t.Fatal("verified full source receipt rejected")}
 rawOnly:=publishedRawSourceTest(t,seg,nil,false,-1,-1,-1)
 if _,err:=VerifyVolumeSourcePublication(seg,nil,rawOnly);err!=nil{
  t.Fatalf("ordinary volume without governed-root policy lost original events: %v",err)
 }
 if _,err:=VerifyScopedPublication([]ScopedProjection{p},full);err==nil{
  t.Fatal("scoped-only proof accepted unreviewed raw records or got full cursor authority")
 }
}
func TestUnfilteredUSNConservationFailsClosedOnLostDuplicateOrAlteredEvent(t *testing.T){
 seg:=exampleScopedSegment(t)
 cases:=[]struct{name string;header bool;skip,duplicate,mutate int}{
  {"missing-header",true,-1,-1,-1},
  {"missing-first-event",false,0,-1,-1},
  {"missing-second-event",false,1,-1,-1},
  {"duplicate",false,-1,0,-1},
  {"altered-source",false,-1,-1,0},
 }
 for _,tc:=range cases{t.Run(tc.name,func(t *testing.T){
  batches:=publishedRawSourceTest(t,seg,nil,tc.header,tc.skip,tc.duplicate,tc.mutate)
  if _,err:=VerifyVolumeSourcePublication(seg,nil,batches);err==nil{
   t.Fatal("unverified or altered full-volume USN record count allowed processed cursor advancement")
  }
 })}
}
func TestRawSourceHeaderRejectsAnyChangedOriginalSHA256(t *testing.T){
 seg:=exampleScopedSegment(t)
 seg.SHA256=strings.Repeat("0",64)
 if _,err:=OriginalVolumeHeader(seg);err==nil{
  t.Fatal("USN source header accepted altered capture digest")
 }
}

func TestSinglePassSourcePublicationRejectsManifestAndDataDrift(t *testing.T){
 seg:=exampleScopedSegment(t)
 batches:=publishedRawSourceTest(t,seg,nil,false,-1,-1,-1)
 if len(batches)!=1{t.Fatal("expected one fixture batch")}
 if _,err:=VerifyVolumeSourcePublication(seg,nil,batches);err!=nil{t.Fatal(err)}
 batch:=batches[0]
 raw,err:=os.ReadFile(batch.ManifestPath)
 if err!=nil{t.Fatal(err)}
 // Even semantically identical manifest JSON must match the live
 // writer's exact captured manifest digest.
 if err:=os.WriteFile(batch.ManifestPath,append(append([]byte(nil),raw...), ' '),0600);err!=nil{t.Fatal(err)}
 if _,err:=VerifyVolumeSourcePublication(seg,nil,batches);err==nil{t.Fatal("changed manifest bytes accepted")}
 if err:=os.WriteFile(batch.ManifestPath,raw,0600);err!=nil{t.Fatal(err)}
 data,err:=os.ReadFile(batch.DataPath)
 if err!=nil{t.Fatal(err)}
 // Same-size valid JSON, changed only a timestamp byte. Source payload
 // semantics alone cannot detect it; the data SHA256 must still fail.
 at:=bytes.Index(data,[]byte(`"written_at":"`))
 if at<0{t.Fatal("missing fixture timestamp")}
 at+=len(`"written_at":"`)
 if data[at]=='9'{data[at]='8'}else{data[at]='9'}
 if err:=os.WriteFile(batch.DataPath,data,0600);err!=nil{t.Fatal(err)}
 if _,err:=VerifyVolumeSourcePublication(seg,nil,batches);err==nil{t.Fatal("changed source bytes accepted")}
}
