// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "path/filepath"
 "strconv"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func groupedSourceFixture(t *testing.T)[]PublicationInterval{
 t.Helper()
 first:=exampleScopedSegment(t)
 second:=first
 second.Batch.StartUSN=first.Batch.NextUSN
 start,err:=strconv.ParseUint(second.Batch.StartUSN,10,64)
 if err!=nil{t.Fatal(err)}
 second.Batch.NextUSN=strconv.FormatUint(start+64,10)
 // An empty original interval is a real interval, not omitted evidence.
 second.Batch.Records=nil
 second.Work=DistinctWork(second.Batch)
 second.Name=segmentNameMust(second.Batch.StartUSN)
 raw,err:=json.Marshal(second.Batch)
 if err!=nil{t.Fatal(err)}
 hash:=sha256.Sum256(raw)
 second.SHA256=hex.EncodeToString(hash[:])
 if _,err:=OriginalVolumeHeader(second);err!=nil{t.Fatal(err)}
 return []PublicationInterval{{Segment:first},{Segment:second}}
}

func writeGroupFixture(t *testing.T,intervals []PublicationInterval,skipSecondHeader bool)[]spool.FinalizedBatch{
 t.Helper()
 dir:=filepath.Join(t.TempDir(),"spool")
 w,err:=spool.NewWriter(dir,spool.DefaultBatchSize,spool.CollectorIdentity{ExecutablePath:"group-test",ExecutableSHA256:strings.Repeat("a",64)})
 if err!=nil{t.Fatal(err)}
 for i,interval:=range intervals{
  h,err:=OriginalVolumeHeader(interval.Segment)
  if err!=nil{t.Fatal(err)}
  if i!=1||!skipSecondHeader{if err:=w.Append("USNVolumeHeader",h.CaptureScopeID,h);err!=nil{t.Fatal(err)}}
  for n,c:=range interval.Segment.Batch.Records{
   if err:=w.Append("USNVolumeChange",h.CaptureScopeID,OriginalVolumeChangeAt(h,n,c));err!=nil{t.Fatal(err)}
  }
 }
 if err:=w.Close();err!=nil{t.Fatal(err)}
 return w.FinalizedBatches()
}

func TestGroupedPublicationPreservesOriginalIntervalsInOneBatch(t *testing.T){
 intervals:=groupedSourceFixture(t)
 batches:=writeGroupFixture(t,intervals,false)
 if len(batches)!=1{t.Fatal("fixture did not pack both intervals into one batch")}
 proof,err:=VerifyVolumePublicationGroup(context.Background(),intervals,batches)
 if err!=nil||proof.IntervalCount()!=2||len(proof.ReleaseMembers())!=1{t.Fatalf("group verification failed: %v",err)}
 if _,err:=VerifyVolumeSourcePublication(intervals[0].Segment,nil,batches);err==nil{t.Fatal("single interval proof accepted unrelated source")}
 if _,err:=VerifyVolumePublicationGroup(context.Background(),intervals,writeGroupFixture(t,intervals,true));err==nil{t.Fatal("missing empty interval header accepted")}
 if _,err:=VerifyVolumePublicationGroup(context.Background(),intervals,append(batches,batches...));err==nil{t.Fatal("duplicated batch accepted")}
 if _,err:=VerifyVolumePublicationGroup(context.Background(),[]PublicationInterval{intervals[1],intervals[0]},batches);err==nil{t.Fatal("noncontiguous original order accepted")}
}
