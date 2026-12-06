// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

import (
 "bytes"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "reflect"
 "strconv"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

const groupIntentVersion="fi-usn-group-publication-intent/1"
const groupReceiptVersion="fi-usn-group-processing-receipt/1"
const MaxPublicationGroupBytes=64<<20
const maxGroupCheckpointBytes=8<<20

type groupIntent struct {
 Version string `json:"version"`
 Intervals []publicationIntervalIdentity `json:"intervals"`
}
type groupReceipt struct {
 Version string `json:"version"`
 Intent groupIntent `json:"intent"`
 Members []spool.ReleasedBatch `json:"members"`
 SHA256 string `json:"sha256"`
}

func groupIntentPath(dir,start string)string{return filepath.Join(dir,"group-publishing-"+segmentNameMust(start))}
func groupReceiptPath(dir,start string)string{return filepath.Join(dir,"group-receipt-"+segmentNameMust(start))}

func readGroupJSON(path string,value any)error{
 info,err:=os.Lstat(path)
 if err!=nil{return err}
 if !info.Mode().IsRegular()||info.Size()<=0||info.Size()>maxGroupCheckpointBytes{return fmt.Errorf("%w: invalid group checkpoint object",ErrCorrupt)}
 f,err:=os.Open(path)
 if err!=nil{return err}
 opened,err:=f.Stat()
 if err!=nil||!os.SameFile(info,opened){_ =f.Close();return fmt.Errorf("%w: group checkpoint object changed",ErrCorrupt)}
 raw,readErr:=io.ReadAll(io.LimitReader(f,maxGroupCheckpointBytes+1))
 if err:=errors.Join(readErr,f.Close());err!=nil{return err}
 if len(raw)>maxGroupCheckpointBytes{return fmt.Errorf("%w: group checkpoint exceeds bound",ErrCorrupt)}
 if err:=strictGroupJSON(raw,value);err!=nil{return fmt.Errorf("%w: invalid group checkpoint: %v",ErrCorrupt,err)}
 return nil
}
func writeExactGroupJSON(path string,value any)error{
 return writeExactGroupJSONWith(path,value,atomicWrite)
}
func writeExactGroupJSONWith(path string,value any,write func(string,[]byte)error)error{
 raw,err:=json.Marshal(value)
 if err!=nil{return err}
 if len(raw)>maxGroupCheckpointBytes{return errors.New("FI group checkpoint exceeds byte bound")}
 if _,err:=os.Lstat(path);err==nil{
  var prior json.RawMessage
  if err:=readGroupJSON(path,&prior);err!=nil{return err}
  if !bytes.Equal(bytes.TrimSpace(prior),raw){return fmt.Errorf("%w: group checkpoint identity conflict",ErrConflict)}
  return nil
 }else if !errors.Is(err,os.ErrNotExist){return err}
 return write(path,raw)
}

func groupIDs(segments []Segment)[]publicationIntervalIdentity{
 ids:=make([]publicationIntervalIdentity,len(segments))
 for i,s:=range segments{ids[i]=publicationIdentity(s)}
 return ids
}
func validateGroupIntent(intent groupIntent,anchor Cursor)error{
 if intent.Version!=groupIntentVersion||len(intent.Intervals)==0||len(intent.Intervals)>MaxPublicationGroupSegments{
  return fmt.Errorf("%w: invalid group intent bound",ErrCorrupt)
 }
 next:=anchor.NextUSN
 for _,id:=range intent.Intervals{
  if id.Scope!=anchor.ScopeID||id.Journal!=anchor.JournalID||id.Start!=next||
   !canonicalDecimal(id.Start)||!canonicalDecimal(id.Next)||!validCaptureSHA256(id.Digest){
   return fmt.Errorf("%w: group interval identity or continuity",ErrCorrupt)
  }
  a,_:=strconv.ParseUint(id.Start,10,64);b,_:=strconv.ParseUint(id.Next,10,64)
  if b<=a{return fmt.Errorf("%w: group interval does not advance",ErrCorrupt)}
  next=id.Next
 }
 return nil
}

func validateGroupReceipt(r groupReceipt,anchor Cursor)error{
 if r.Version!=groupReceiptVersion{return fmt.Errorf("%w: group receipt version",ErrCorrupt)}
 if err:=validateGroupIntent(r.Intent,anchor);err!=nil{return err}
 if len(r.Members)==0||len(r.Members)>spool.MaxCheckpointReleaseMembers{return fmt.Errorf("%w: group release membership bound",ErrCorrupt)}
 seen:=map[string]bool{}
 for _,m:=range r.Members{
  ref,err:=spool.ReleasedBatchReference("batch-"+m.BatchID+".manifest.json",m.ManifestSHA256,m.DataSHA256,m.RecordCount)
  k:=strings.ToLower(m.BatchID)
  if err!=nil||ref!=m||seen[k]{return fmt.Errorf("%w: invalid group release reference",ErrCorrupt)}
  seen[k]=true
 }
 digest:=r.SHA256
 r.SHA256=""
 raw,err:=json.Marshal(r)
 if err!=nil{return err}
 sum:=sha256.Sum256(raw)
 if hex.EncodeToString(sum[:])!=digest{return fmt.Errorf("%w: group receipt digest changed",ErrCorrupt)}
 return nil
}

func readExactGroupSegments(dir string,anchor,capture Cursor,intent groupIntent)([]Segment,error){
 return readExactGroupSegmentsWithWitness(dir,anchor,capture,intent,nil)
}
func readExactGroupSegmentsWithWitness(dir string,anchor,capture Cursor,intent groupIntent,witness *groupSourceWitness)([]Segment,error){
 if err:=validateGroupIntent(intent,anchor);err!=nil{return nil,err}
 limit,_:=strconv.ParseUint(capture.NextUSN,10,64)
 total:=0
 var size int64
 out:=make([]Segment,0,len(intent.Intervals))
 for _,id:=range intent.Intervals{
  end,_:=strconv.ParseUint(id.Next,10,64)
  if end>limit{return nil,fmt.Errorf("%w: group exceeds captured boundary",ErrGap)}
  name:=segmentNameMust(id.Start)
  info,err:=os.Lstat(filepath.Join(dir,name))
  if err!=nil{return nil,err}
  if info.Size()>MaxPublicationGroupBytes-size{return nil,fmt.Errorf("%w: group source byte bound",ErrCorrupt)}
  size+=info.Size()
  var file groupEnvelopeWitness
  var target *groupEnvelopeWitness
  if witness!=nil{target=&file}
  seg,err:=loadSegmentAtWithWitness(dir,name,capture,target)
  if err!=nil{return nil,err}
  if publicationIdentity(seg)!=id{return nil,fmt.Errorf("%w: original group source changed",ErrCorrupt)}
  if len(seg.Batch.Records)>MaxPublicationGroupRecords-total{return nil,fmt.Errorf("%w: group source record bound",ErrCorrupt)}
  total+=len(seg.Batch.Records)
  out=append(out,seg)
  if witness!=nil{
   if file.bytes!=info.Size(){return nil,fmt.Errorf("%w: source size changed during intent verification",ErrCorrupt)}
   witness.files=append(witness.files,file)
  }
 }
 return out,nil
}

// NextPublicationGroup takes a short immutable cursor snapshot. All source
// segment IO/hashing occurs outside the raw-capture lock. The single
// processing owner either resumes the exact durable group or selects a
// contiguous bounded prefix of the already captured original segments.
func (s *Store) NextPublicationGroup()([]Segment,bool,error){
 w:=new(PublicationWindow)
 segments,recovering,_,err:=w.Poll(s)
 return segments,recovering,err
}

// PublicationWindow is private to a single processing worker. It accumulates
// already durable raw intervals without advancing any cursor or creating a
// publication intent. Poll reads only the new suffix; a crash before intent
// leaves the original capture available for an exact replay.
type PublicationWindow struct {
 owner *Store
 anchor Cursor
 pos string
 count,records int
 bytes int64
}

// Poll returns only newly selected intervals, an existing intent recovery
// indication, and a capacity-full indication. A full window must be committed
// before another window can begin. All filesystem IO is outside capture lock.
func(w *PublicationWindow)Poll(s *Store)([]Segment,bool,bool,error){
 if w==nil||s==nil{return nil,false,false,errors.New("FI source window missing")}
 s.mu.Lock()
 anchor,capture:=s.processed,s.capture
 s.mu.Unlock()
 if w.owner==nil{w.owner=s;w.anchor=anchor;w.pos=anchor.NextUSN}
 if w.owner!=s||w.anchor!=anchor{return nil,false,false,fmt.Errorf("%w: source window cursor changed",ErrConflict)}
 if w.count==0 {
  if anchor.NextUSN==capture.NextUSN{return nil,false,false,nil}
  var intent groupIntent
  if err:=readGroupJSON(groupIntentPath(s.dir,anchor.NextUSN),&intent);err==nil{
   segments,err:=readExactGroupSegments(s.dir,anchor,capture,intent)
   return segments,true,true,err
  }else if !errors.Is(err,os.ErrNotExist){return nil,false,false,err}
 }
 limit,_:=strconv.ParseUint(capture.NextUSN,10,64)
 var segments []Segment
 full:=false
 for w.pos!=capture.NextUSN&&w.count<MaxPublicationGroupSegments{
  name:=segmentNameMust(w.pos)
  info,err:=os.Lstat(filepath.Join(s.dir,name))
  if err!=nil{return nil,false,false,fmt.Errorf("%w: source group interval %s: %v",ErrGap,w.pos,err)}
  if info.Size()>MaxPublicationGroupBytes-w.bytes{
   if w.count==0{return nil,false,false,errors.New("single raw source interval exceeds group byte bound")}
   full=true;break
  }
  seg,err:=loadSegmentAt(s.dir,name,capture)
  if err!=nil{return nil,false,false,err}
  if seg.Batch.StartUSN!=w.pos{return nil,false,false,fmt.Errorf("%w: group source gap",ErrGap)}
  end,_:=strconv.ParseUint(seg.Batch.NextUSN,10,64)
  if end>limit{return nil,false,false,fmt.Errorf("%w: group source exceeds durable capture cursor",ErrCorrupt)}
  if len(seg.Batch.Records)>MaxPublicationGroupRecords-w.records{
   if w.count==0{return nil,false,false,errors.New("single raw source interval exceeds group record bound")}
   full=true;break
  }
  if _,err:=os.Lstat(publicationIntentPath(s.dir,seg));err==nil{return nil,false,false,fmt.Errorf("%w: legacy single interval intent in independent group",ErrAmbiguousPublication)
  }else if !errors.Is(err,os.ErrNotExist){return nil,false,false,err}
  w.records+=len(seg.Batch.Records);w.bytes+=info.Size();w.count++
  segments=append(segments,seg);w.pos=seg.Batch.NextUSN
 }
 full=full||w.count>=MaxPublicationGroupSegments||w.records>=MaxPublicationGroupRecords||w.bytes>=MaxPublicationGroupBytes
 return segments,false,full,nil
}

// BeginPublicationGroup persists ONE intent for the entire original range,
// before any spool record is appended. No partial intent set exists.
func (s *Store) BeginPublicationGroup(segments []Segment)error{
 if s==nil{return errors.New("FI source store missing")}
 s.mu.Lock()
 anchor,capture:=s.processed,s.capture
 s.mu.Unlock()
 intent:=groupIntent{Version:groupIntentVersion,Intervals:groupIDs(segments)}
 witness:=&groupSourceWitness{anchor:anchor,intent:intent}
 originals,err:=readExactGroupSegmentsWithWitness(s.dir,anchor,capture,intent,witness)
 if err!=nil{return err}
 // In addition to the retained batch digest, compare the actual exclusion
 // receipt used by the caller. It is not covered by the retained batch hash.
 for i,original:=range originals{
  if !reflect.DeepEqual(original.Batch,segments[i].Batch)||!reflect.DeepEqual(original.Exclusion,segments[i].Exclusion){
   return fmt.Errorf("%w: prepared group differs from verified source",ErrConflict)
  }
 }
 s.mu.Lock()
 defer s.mu.Unlock()
 if s.processed!=anchor{return fmt.Errorf("%w: group processing cursor changed",ErrConflict)}
 if _,err:=os.Lstat(groupIntentPath(s.dir,anchor.NextUSN));err==nil{return ErrAmbiguousPublication
 }else if !errors.Is(err,os.ErrNotExist){return err}
 for _,seg:=range segments{
  if err:=s.blockUnresolvedPublicationLocked(seg);err!=nil{return err}
 }
 if err:=writeExactGroupJSONWith(groupIntentPath(s.dir,anchor.NextUSN),intent,s.writeAccountedMetadata);err!=nil{return err}
 s.liveGroupWitness=witness
 return nil
}

// CommitPublicationGroup persists the full verified membership, then moves
// processed.json ONCE. Release is performed by the caller only after this
// transaction succeeds. No member shared by multiple intervals is released
// from a partial cursor transition.
func (s *Store) CommitPublicationGroup(proof GroupPublicationProof)error{
 if s==nil||len(proof.intervals)==0{return errors.New("FI verified group proof missing")}
 s.mu.Lock()
 anchor,capture:=s.processed,s.capture
 witness:=s.liveGroupWitness
 s.mu.Unlock()
 var intent groupIntent
 if err:=readGroupJSON(groupIntentPath(s.dir,anchor.NextUSN),&intent);err!=nil{return err}
 if !reflect.DeepEqual(intent.Intervals,proof.intervals){return fmt.Errorf("%w: proof differs from group intent",ErrConflict)}
 if witness!=nil{
  if err:=witness.verify(s.dir,anchor,capture,intent);err!=nil{return err}
 }else{
  // A restarted processor has no process-local witness: retain the
  // complete independent source validation and recovery contract.
  if _,err:=readExactGroupSegments(s.dir,anchor,capture,intent);err!=nil{return err}
 }
 r:=groupReceipt{Version:groupReceiptVersion,Intent:intent,Members:proof.ReleaseMembers()}
 raw,err:=json.Marshal(r)
 if err!=nil{return err}
 sum:=sha256.Sum256(raw);r.SHA256=hex.EncodeToString(sum[:])
 if err:=validateGroupReceipt(r,anchor);err!=nil{return err}
 s.mu.Lock()
 defer s.mu.Unlock()
 if s.processed!=anchor{return fmt.Errorf("%w: group cursor changed before commit",ErrConflict)}
 if err:=writeExactGroupJSONWith(groupReceiptPath(s.dir,anchor.NextUSN),r,s.writeAccountedMetadata);err!=nil{return err}
 next:=anchor;next.NextUSN=intent.Intervals[len(intent.Intervals)-1].Next
 if err:=s.writeAccountedMetadata(filepath.Join(s.dir,processedName),mustJSON(next));err!=nil{return err}
 s.processed=next
 s.liveGroupWitness=nil
 return nil
}

// Startup only, before capture starts. A complete group receipt recovers
// exactly one whole cursor transition. Partial spool output has no receipt
// and stays unreleased for exact reconciliation.
func(s *Store)recoverGroupReceiptLocked()(bool,error){
 var r groupReceipt
 if err:=readGroupJSON(groupReceiptPath(s.dir,s.processed.NextUSN),&r);errors.Is(err,os.ErrNotExist){return false,nil
 }else if err!=nil{return false,err}
 if err:=validateGroupReceipt(r,s.processed);err!=nil{return false,err}
 var intent groupIntent
 if err:=readGroupJSON(groupIntentPath(s.dir,s.processed.NextUSN),&intent);err!=nil{return false,err}
 if !reflect.DeepEqual(intent,r.Intent){return false,fmt.Errorf("%w: group receipt intent changed",ErrCorrupt)}
 if _,err:=readExactGroupSegments(s.dir,s.processed,s.capture,intent);err!=nil{return false,err}
 next:=s.processed;next.NextUSN=intent.Intervals[len(intent.Intervals)-1].Next
 if err:=s.writeAccountedMetadata(filepath.Join(s.dir,processedName),mustJSON(next));err!=nil{return false,err}
 s.processed=next
 return true,nil
}

func(s *Store)replayGroupRelease(path,name string,processed Cursor,publish func([]spool.ReleasedBatch)error)error{
 var r groupReceipt
 if err:=readGroupJSON(path,&r);err!=nil{return err}
 if len(r.Intent.Intervals)==0{return fmt.Errorf("%w: empty group receipt",ErrCorrupt)}
 anchor:=processed;anchor.NextUSN=r.Intent.Intervals[0].Start
 if name!="group-receipt-"+segmentNameMust(anchor.NextUSN){return fmt.Errorf("%w: group receipt name differs",ErrCorrupt)}
 if err:=validateGroupReceipt(r,anchor);err!=nil{return err}
 var intent groupIntent
 if err:=readGroupJSON(groupIntentPath(s.dir,anchor.NextUSN),&intent);err!=nil{return err}
 if !reflect.DeepEqual(intent,r.Intent){return fmt.Errorf("%w: group replay intent changed",ErrCorrupt)}
 // A validated durable floor proves all prior grouped source receipts
 // have been transferred. Replay their releases without requiring the
 // retired original bytes. Never skip validation for a straddling group.
 if s.retention!=nil&&cursorAtOrBefore(intent.Intervals[len(intent.Intervals)-1].Next,s.retention.After.NextUSN)&&s.boundedOriginal!=nil{
  // Authority retirement already proves durable sender custody. Do not
  // recreate obsolete release objects after the sender has retired them.
  return nil
 }
 if s.retention==nil||!cursorAtOrBefore(intent.Intervals[len(intent.Intervals)-1].Next,s.retention.After.NextUSN){
  if _,err:=readExactGroupSegments(s.dir,anchor,processed,intent);err!=nil{return err}
 }
 if err:=publish(r.Members);err!=nil{return fmt.Errorf("%w: %v",ErrReleasePending,err)}
 return nil
}
