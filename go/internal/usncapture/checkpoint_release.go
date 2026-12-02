// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

import (
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "sort"
 "strconv"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

var ErrReleasePending=errors.New("FI committed USN publication release requires recovery")
type processingReceipt struct{
 Version string `json:"version"`
 SourceBatchSHA256 string `json:"source_batch_sha256"`
 SpoolProof string `json:"spool_proof"`
 StartUSN string `json:"start_usn"`
 NextUSN string `json:"next_usn"`
 ReleaseMembers []spool.ReleasedBatch `json:"release_members,omitempty"`
}

func validateProcessingRelease(r processingReceipt)error{
 if len(r.ReleaseMembers)==0||!validVolumeSpoolProof(r.SpoolProof){
  return fmt.Errorf("%w: missing exact release membership",ErrCorrupt)
 }
 seen:=map[string]bool{}
 facts:=make([]string,0,len(r.ReleaseMembers))
 for _,m:=range r.ReleaseMembers{
  ref,err:=spool.ReleasedBatchReference("batch-"+m.BatchID+".manifest.json",m.ManifestSHA256,m.DataSHA256,m.RecordCount)
  key:=strings.ToLower(m.BatchID)
  if err!=nil||ref!=m||seen[key]{return fmt.Errorf("%w: invalid release member",ErrCorrupt)}
  seen[key]=true
  facts=append(facts,m.BatchID+":"+m.DataSHA256)
 }
 sort.Strings(facts)
 digest:=sha256.Sum256([]byte(strings.Join(facts,"\n")))
 if r.SpoolProof!=volumeProofPrefix+hex.EncodeToString(digest[:]){
  return fmt.Errorf("%w: release members differ from original verified spool proof",ErrCorrupt)
 }
 return nil
}

// ReplayCommittedCheckpointReleases is a startup-only operation under the
// exclusive volume owner, before raw capture begins. It recovers only
// receipts whose source cursor transition is already committed. Sender
// release writes happen OUTSIDE the capture store lock.
func (s *Store) ReplayCommittedCheckpointReleases(publish func([]spool.ReleasedBatch)error)error{
 if s==nil||publish==nil{return errors.New("FI USN release replay requires store and publisher")}
 processed:=s.ProcessingCursor()
 boundary,err:=strconv.ParseUint(processed.NextUSN,10,64)
 if err!=nil{return err}
 entries,err:=os.ReadDir(s.dir)
 if err!=nil{return err}
 for _,e:=range entries{
  if strings.HasPrefix(e.Name(),"group-receipt-batch-")&&strings.HasSuffix(e.Name(),".json"){
   if !e.Type().IsRegular(){return fmt.Errorf("%w: nonregular group receipt",ErrCorrupt)}
   if err:=s.replayGroupRelease(filepath.Join(s.dir,e.Name()),e.Name(),processed,publish);err!=nil{return err}
   continue
  }
  if !strings.HasPrefix(e.Name(),"receipt-batch-")||!strings.HasSuffix(e.Name(),".json"){continue}
  if !e.Type().IsRegular(){return fmt.Errorf("%w: nonregular source receipt",ErrCorrupt)}
  file,err:=os.Open(filepath.Join(s.dir,e.Name()))
  if err!=nil{return err}
  const maxReceipt=8*1024*1024
  raw,readErr:=io.ReadAll(io.LimitReader(file,maxReceipt+1))
  if err:=errors.Join(readErr,file.Close());err!=nil{return err}
  if len(raw)>maxReceipt{return fmt.Errorf("%w: receipt exceeds release bound",ErrCorrupt)}
  dec:=json.NewDecoder(strings.NewReader(string(raw)));dec.DisallowUnknownFields()
  var r processingReceipt
  if err:=dec.Decode(&r);err!=nil{return err}
  var extra any
  if err:=dec.Decode(&extra);err!=io.EOF{return fmt.Errorf("%w: trailing release receipt",ErrCorrupt)}
  end,err:=strconv.ParseUint(r.NextUSN,10,64)
  if err!=nil||end>boundary{return fmt.Errorf("%w: receipt beyond committed cursor",ErrCorrupt)}
  start,err:=strconv.ParseUint(r.StartUSN,10,64)
  if err!=nil||start>=end||e.Name()!="receipt-"+segmentName(start){
   return fmt.Errorf("%w: release receipt interval identity",ErrCorrupt)
  }
  // Fresh independent installation only: legacy processed receipts cannot
  // prove the exact release membership, and are not imported.
  if r.Version!=SchemaVersion||len(r.ReleaseMembers)==0{return fmt.Errorf("%w: missing independent release receipt",ErrCorrupt)}
  if err:=validateProcessingRelease(r);err!=nil{return err}
  s.mu.Lock()
  seg,readErr:=s.loadSegmentLocked(segmentName(start))
  if readErr==nil{
   if seg.SHA256!=r.SourceBatchSHA256||seg.Batch.StartUSN!=r.StartUSN||seg.Batch.NextUSN!=r.NextUSN||!matchesBatch(processed,seg.Batch){
    readErr=fmt.Errorf("%w: release receipt source mismatch",ErrCorrupt)
   }else{readErr=s.requirePublicationIntentLocked(seg)}
  }
  s.mu.Unlock()
  if readErr!=nil{return readErr}
  if err:=publish(r.ReleaseMembers);err!=nil{return fmt.Errorf("%w: %v",ErrReleasePending,err)}
 }
 return nil
}
