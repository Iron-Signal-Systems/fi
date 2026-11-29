// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package usncapture

import(
 "path/filepath"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func testAttestedSpool(t *testing.T,seg Segment,includeReceipt,extraReceipt bool)[]spool.FinalizedBatch{
 t.Helper()
 dir:=filepath.Join(t.TempDir(),"spool")
 writer,err:=spool.NewWriter(dir,spool.DefaultBatchSize,spool.CollectorIdentity{
  ExecutablePath:"fi-custody-test",ExecutableSHA256:strings.Repeat("a",64),
 })
 if err!=nil{t.Fatal(err)}
 header,err:=OriginalVolumeHeader(seg)
 if err!=nil{t.Fatal(err)}
 if err:=writer.Append("USNVolumeHeader",seg.Batch.ScopeID,header);err!=nil{t.Fatal(err)}
 if includeReceipt{
  if err:=writer.Append("USNCustodyExclusion",seg.Batch.ScopeID,*seg.Exclusion);err!=nil{t.Fatal(err)}
 }
 if extraReceipt{
  if err:=writer.Append("USNCustodyExclusion",seg.Batch.ScopeID,*seg.Exclusion);err!=nil{t.Fatal(err)}
 }
 for i,change:=range seg.Batch.Records{
  item:=OriginalVolumeChangeAt(header,i,change)
  if err:=writer.Append("USNVolumeChange",seg.Batch.ScopeID,item);err!=nil{t.Fatal(err)}
 }
 if err:=writer.Close();err!=nil{t.Fatal(err)}
 return writer.FinalizedBatches()
}
func TestAttestedUSNVolumePublicationRequiresExactReceipt(t *testing.T){
 s,_,_,batch,receipt,state:=signedExcludedQueueFixture(t)
 if err:=s.AppendAttested(batch,receipt,state);err!=nil{t.Fatal(err)}
 seg,ok,err:=s.Next()
 if err!=nil||!ok{t.Fatal(err)}
 header,err:=OriginalVolumeHeader(seg)
 if err!=nil||header.Version!=VolumeSourceAttestedVersion{
  t.Fatalf("v2 source header was not attested: %+v %v",header,err)
 }
 good:=testAttestedSpool(t,seg,true,false)
 proof,err:=VerifyVolumeSourcePublication(seg,nil,good)
 if err!=nil||!proof.volumeRawVerified{
  t.Fatalf("attested retained records and exclusion not verified: %+v %v",proof,err)
 }
 missing:=testAttestedSpool(t,seg,false,false)
 if _,err:=VerifyVolumeSourcePublication(seg,nil,missing);err==nil{
  t.Fatal("missing signed exclusion accepted as complete NTFS source")
 }
 duplicated:=testAttestedSpool(t,seg,true,true)
 if _,err:=VerifyVolumeSourcePublication(seg,nil,duplicated);err==nil{
  t.Fatal("duplicate USN exclusion receipt accepted")
 }
 legacy:=seg
 legacy.Exclusion=nil
 legacy.CustodyState=nil
 if _,err:=VerifyVolumeSourcePublication(legacy,nil,good);err==nil{
  t.Fatal("legacy unfiltered source accepted filtered spool publication")
 }
}
