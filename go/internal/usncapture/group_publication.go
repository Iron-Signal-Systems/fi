// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

import (
 "bufio"
 "bytes"
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "reflect"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

// Allows a 290-second window at 250ms capture cadence (1160 polls),
// with headroom for multiple captured segments per poll. These are raw
// source safety ceilings; the encoded transport policy can close sooner.
const MaxPublicationGroupSegments=2048
const MaxPublicationGroupRecords=250000

// PublicationInterval preserves the original immutable interval, including
// independently derived governed projections. Grouping only changes FI spool
// packing; no native source intervals, record ordinals or wire kinds merge.
type PublicationInterval struct {
 Segment Segment
 Projections []ScopedProjection
}

type publicationIntervalIdentity struct {
 Scope,Journal,Start,Next,Digest string
}

func publicationIdentity(seg Segment)publicationIntervalIdentity{
 return publicationIntervalIdentity{Scope:seg.Batch.ScopeID,Journal:seg.Batch.JournalID,Start:seg.Batch.StartUSN,Next:seg.Batch.NextUSN,Digest:seg.SHA256}
}

// GroupPublicationProof is opaque to callers. The future group cursor
// transaction must persist the ENTIRE membership before releasing ANY batch.
type GroupPublicationProof struct {
 intervals []publicationIntervalIdentity
 members []spool.ReleasedBatch
}
func(p GroupPublicationProof) ReleaseMembers()[]spool.ReleasedBatch{
 return append([]spool.ReleasedBatch(nil),p.members...)
}
func(p GroupPublicationProof) IntervalCount()int{return len(p.intervals)}

type groupExpectedInterval struct {
 source Segment
 header VolumeSourceHeader
 projections map[string]ScopedProjection
 gotProjections map[string]bool
 seenHeader,seenExclusion bool
 seenChanges []bool
 count int
}

func strictGroupJSON(raw []byte,dst any)error{
 dec:=json.NewDecoder(bytes.NewReader(raw));dec.DisallowUnknownFields()
 if err:=dec.Decode(dst);err!=nil{return err}
 var extra any
 if err:=dec.Decode(&extra);err!=io.EOF{return errors.New("trailing group USN JSON")}
 return nil
}

func preparePublicationGroup(intervals []PublicationInterval)(map[publicationIntervalIdentity]*groupExpectedInterval,[]publicationIntervalIdentity,error){
 if len(intervals)==0||len(intervals)>MaxPublicationGroupSegments{return nil,nil,errors.New("FI USN group segment bound exceeded")}
 states:=make(map[publicationIntervalIdentity]*groupExpectedInterval,len(intervals))
 ids:=make([]publicationIntervalIdentity,0,len(intervals))
 total:=0
 for i,interval:=range intervals{
  seg:=interval.Segment
  header,err:=OriginalVolumeHeader(seg)
  if err!=nil{return nil,nil,err}
  if i>0{
   prev:=intervals[i-1].Segment.Batch
   if prev.NextUSN!=header.StartUSN||prev.ScopeID!=header.CaptureScopeID||
    prev.JournalID!=header.JournalID||prev.VolumeIdentity!=header.VolumeIdentity{
    return nil,nil,errors.New("FI USN publication group is not one contiguous physical source")
   }
  }
  id:=publicationIdentity(seg)
  if _,ok:=states[id];ok{return nil,nil,errors.New("duplicate group source interval")}
  if len(seg.Batch.Records)>MaxPublicationGroupRecords-total{return nil,nil,errors.New("FI group original record bound exceeded")}
  total+=len(seg.Batch.Records)
  state:=&groupExpectedInterval{source:seg,header:header,projections:map[string]ScopedProjection{},
   gotProjections:map[string]bool{},seenChanges:make([]bool,len(seg.Batch.Records))}
  for _,p:=range interval.Projections{
   if p.Version!=ScopedProjectionVersion||p.GovernedScopeID==""||p.CaptureScopeID!=id.Scope||p.JournalID!=id.Journal||
    p.StartUSN!=id.Start||p.NextUSN!=id.Next||p.SourceBatchSHA256!=id.Digest||p.VolumeIdentity!=header.VolumeIdentity{
    return nil,nil,errors.New("FI grouped governed projection escaped original interval")
   }
   if _,ok:=state.projections[p.GovernedScopeID];ok{return nil,nil,errors.New("duplicate grouped projection")}
   state.projections[p.GovernedScopeID]=p
  }
  states[id]=state
  ids=append(ids,id)
 }
 return states,ids,nil
}

func matchGroupRecord(states map[publicationIntervalIdentity]*groupExpectedInterval,r spool.Record)error{
 if r.Version!=spool.RecordVersion{return errors.New("invalid grouped USN spool version")}
 // Decode each record once into its strict concrete wire type. The
 // typed source identity routes the record to the exact interval.
 lookup:=func(scope,journal,start,next,digest string)(*groupExpectedInterval,error){
  state,ok:=states[publicationIntervalIdentity{Scope:scope,Journal:journal,Start:start,Next:next,Digest:digest}]
  if !ok{return nil,errors.New("FI grouped spool record has foreign original interval")}
  return state,nil
 }
 switch r.RecordKind{
 case "USNVolumeHeader":
  var h VolumeSourceHeader
  if err:=strictGroupJSON(r.Payload,&h);err!=nil{return err}
  state,err:=lookup(h.CaptureScopeID,h.JournalID,h.StartUSN,h.NextUSN,h.SourceBatchSHA256)
  if err!=nil{return err}
  if state.seenHeader||r.ScopeID!=h.CaptureScopeID||!reflect.DeepEqual(h,state.header){return errors.New("FI grouped original header changed or duplicated")}
  state.seenHeader=true
 case "USNVolumeChange":
  var c VolumeSourceChange
  if err:=strictGroupJSON(r.Payload,&c);err!=nil{return err}
  state,err:=lookup(c.CaptureScopeID,c.JournalID,c.StartUSN,c.NextUSN,c.SourceBatchSHA256)
  if err!=nil{return err}
  n:=c.RecordOrdinal
  if r.ScopeID!=c.CaptureScopeID||n<0||n>=len(state.seenChanges)||state.seenChanges[n]||
   !reflect.DeepEqual(c,OriginalVolumeChangeAt(state.header,n,state.source.Batch.Records[n])){
   return errors.New("FI grouped original event changed, duplicated or out of range")
  }
  state.seenChanges[n]=true
  state.count++
 case "USNCustodyExclusion":
  var e records.USNCustodyExclusionReceipt
  if err:=strictGroupJSON(r.Payload,&e);err!=nil{return err}
  state,err:=lookup(e.CaptureScopeID,e.JournalID,e.StartUSN,e.NextUSN,e.RetainedBatchSHA256)
  if err!=nil{return err}
  if state.seenExclusion||r.ScopeID!=e.CaptureScopeID||state.source.Exclusion==nil||
   records.ValidateUSNCustodyExclusionReceipt(e)!=nil||!reflect.DeepEqual(e,*state.source.Exclusion){
   return errors.New("FI grouped original exclusion changed or duplicated")
  }
  state.seenExclusion=true
 case "USNScopedCapture":
  var p ScopedProjection
  if err:=strictGroupJSON(r.Payload,&p);err!=nil{return err}
  state,err:=lookup(p.CaptureScopeID,p.JournalID,p.StartUSN,p.NextUSN,p.SourceBatchSHA256)
  if err!=nil{return err}
  want,ok:=state.projections[r.ScopeID]
  if !ok||state.gotProjections[r.ScopeID]||!reflect.DeepEqual(p,want){return errors.New("FI grouped governed projection changed or duplicated")}
  state.gotProjections[r.ScopeID]=true
 default:return fmt.Errorf("unreviewed grouped USN record %q",r.RecordKind)
 }
 return nil
}

// VerifyVolumePublicationGroup checks mixed-interval FI spool batches with
// ONE data pass per batch, exact original conservation per interval and a
// single immutable release membership. No per-interval spool rescans.
func VerifyVolumePublicationGroup(ctx context.Context,intervals []PublicationInterval,batches []spool.FinalizedBatch)(GroupPublicationProof,error){
 var zero GroupPublicationProof
 if ctx==nil||len(batches)==0||len(batches)>spool.MaxCheckpointReleaseMembers{return zero,errors.New("FI group requires bounded verified batches")}
 states,ids,err:=preparePublicationGroup(intervals)
 if err!=nil{return zero,err}
 seen:=map[string]bool{}
 members:=make([]spool.ReleasedBatch,0,len(batches))
 for _,batch:=range batches{
  if err:=ctx.Err();err!=nil{return zero,err}
  f,err:=os.Open(batch.ManifestPath)
  if err!=nil{return zero,err}
  hash:=sha256.New()
  manifest,decodeErr:=spool.DecodeManifest(io.TeeReader(f,hash))
  if err:=errors.Join(decodeErr,f.Close());err!=nil{return zero,err}
  digest:=hex.EncodeToString(hash.Sum(nil))
  dataPath:=filepath.Join(filepath.Dir(batch.ManifestPath),manifest.DataFile)
  if manifest!=batch.Manifest||dataPath!=batch.DataPath||
   (batch.ManifestSHA256!=""&&digest!=batch.ManifestSHA256)||seen[strings.ToLower(manifest.BatchID)]{
   return zero,errors.New("FI grouped spool batch metadata changed or duplicated")
  }
  seen[strings.ToLower(manifest.BatchID)]=true
  data,err:=os.Open(dataPath)
  if err!=nil{return zero,err}
  h:=sha256.New()
  reader:=bufio.NewReader(io.TeeReader(data,h))
  var bytesRead int64
  count:=0
  scanErr:=func()error{
   for{
    if err:=ctx.Err();err!=nil{return err}
    line,err:=reader.ReadBytes('\n')
    if len(line)>0{
     if int64(len(line))>manifest.DataBytes-bytesRead||count>=manifest.RecordCount||line[len(line)-1]!='\n'{return errors.New("FI grouped spool record exceeds exact manifest")}
     bytesRead+=int64(len(line));count++
     var r spool.Record
     if e:=strictGroupJSON(line,&r);e!=nil{return e}
     if e:=matchGroupRecord(states,r);e!=nil{return e}
    }
    if err==io.EOF{return nil}
    if err!=nil{return err}
   }
  }()
  if err:=errors.Join(scanErr,data.Close());err!=nil{return zero,err}
  if err:=spool.VerifyManifestData(manifest,spool.DataInspection{DataBytes:bytesRead,DataSHA256:hex.EncodeToString(h.Sum(nil)),RecordCount:count});err!=nil{return zero,err}
  m,err:=spool.ReleasedBatchReference(batch.ManifestPath,digest,manifest.DataSHA256,manifest.RecordCount)
  if err!=nil{return zero,err}
  members=append(members,m)
 }
 for _,id:=range ids{
  s:=states[id]
  if !s.seenHeader||s.count!=len(s.seenChanges)||s.seenExclusion!=(s.source.Exclusion!=nil)||len(s.gotProjections)!=len(s.projections){
   return zero,fmt.Errorf("FI grouped interval %s..%s not fully conserved",id.Start,id.Next)
  }
 }
 return GroupPublicationProof{intervals:ids,members:members},nil
}
