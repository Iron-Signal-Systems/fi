// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package securityevent

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "os"
 "reflect"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/adaptivework"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/securitycapture"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

// Independent safety ceilings for raw source membership. Normal closure
// follows the configured spool limits and age, not the native read size.
const maxCapturedGroupSegments=8192
const maxCapturedGroupEvents=spool.MaxReplayGroupRecords-1
const maxCapturedGroupRawBytes=64<<20
const capturedGroupDelay=2*time.Second
const capturedGroupVersion="fi-security-captured-group/1"

type capturedGroupStage struct{
 Version string
 Before,After securitycapture.Cursor
 Segments []PreparedSecuritySegment
 Coverage records.WindowsSecurityCoverageObservation
 ScopeID,WrittenAt string
 Collector spool.CollectorIdentity
 Limits spool.ReplayLimits
}

func(p *CaptureProcessor)groupStagePath()string{return p.path+".group"}
func(p *CaptureProcessor)loadGroupStage()(capturedGroupStage,error){
 var v capturedGroupStage
 err:=readCaptureProcessingBounded(p.groupStagePath(),&v,capturedStageLimit)
 return v,err
}

func(v capturedGroupStage)replay()(spool.ReplayGroup,int,error){
 if v.Version!=capturedGroupVersion||len(v.Segments)<1||len(v.Segments)>maxCapturedGroupSegments||
  v.After.Sequence<=v.Before.Sequence||v.After.Sequence-v.Before.Sequence!=uint64(len(v.Segments))||
  v.ScopeID==""{return spool.ReplayGroup{},0,errors.New("invalid frozen Security group boundary")}
 if err:=records.ValidateWindowsSecurityCoverageObservation(v.Coverage);err!=nil{return spool.ReplayGroup{},0,err}
 // The final raw segment hash commits the entire immutable raw prefix.
 // Domain-separate this group from the old single-segment publication,
 // and bind both ends so later group sizes cannot change an old identity.
 key:=sha256.Sum256([]byte(capturedGroupVersion+":"+v.Before.SHA256+":"+v.After.SHA256))
 g:=spool.ReplayGroup{Key:hex.EncodeToString(key[:]),WrittenAt:v.WrittenAt,Collector:v.Collector,Limits:v.Limits}
 appendRecord:=func(kind string,payload any)error{
  raw,err:=json.Marshal(payload)
  if err!=nil{return err}
  g.Records=append(g.Records,spool.ReplayRecord{Kind:kind,ScopeID:v.ScopeID,Payload:raw})
  return nil
 }
 if err:=appendRecord("WindowsSecurityCoverage",v.Coverage);err!=nil{return g,0,err}
 total,selected:=0,0
 for i,p:=range v.Segments{
  if p.Sequence!=v.Before.Sequence+uint64(i)+1||len(p.RawSHA256)!=64||p.BookmarkXML==""||
   p.SourceMatchingEvents<1||p.SourceMatchingEvents>securitycapture.MaxEvents||
   p.IgnoredEvents<0||p.SourceMatchingEvents!=len(p.Selected)+p.IgnoredEvents{
   return g,0,errors.New("invalid frozen Security segment membership")
  }
  total+=p.SourceMatchingEvents
  for _,e:=range p.Selected{
   if err:=records.ValidateWindowsSecurityEventObservation(e);err!=nil{return g,0,err}
   if err:=appendRecord("WindowsSecurityEvent",e);err!=nil{return g,0,err}
   selected++
  }
 }
 last:=v.Segments[len(v.Segments)-1]
 if total>maxCapturedGroupEvents||last.RawSHA256!=v.After.SHA256||last.BookmarkXML!=v.After.BookmarkXML{
  return g,0,errors.New("Security frozen group end or count differs")
 }
 return g,selected,nil
}

// Check every original segment against the frozen identity, including
// source-matching counts. No derived observation can extend the checkpoint.
func(p *CaptureProcessor)verifyGroupSource(v capturedGroupStage)error{
 cursor:=v.Before
 reader:=p.store.NewOrderedReader(cursor)
 for _,prepared:=range v.Segments{
  seg,next,ok,err:=reader.Next()
  if err!=nil{return err}
  if !ok||seg.Sequence!=prepared.Sequence||seg.SHA256!=prepared.RawSHA256||
   seg.Batch.BookmarkXML!=prepared.BookmarkXML||len(seg.Batch.Events)!=prepared.SourceMatchingEvents{
   return errors.New("Security frozen group original source differs")
  }
  cursor=next
 }
 if cursor!=v.After{return errors.New("Security frozen group cursor differs")}
 return nil
}

func(p *CaptureProcessor)verifyFrozenGroupRelease(t captureProcessingTransaction)error{
 v,err:=p.loadGroupStage()
 if err!=nil{return err}
 if v.Before!=t.Before.Cursor||v.After!=t.After.Cursor||len(v.Segments)!=t.GroupSegments{
  return errors.New("Security pending group differs from frozen boundaries")
 }
 if err:=p.verifyGroupSource(v);err!=nil{return err}
 g,count,err:=v.replay()
 if err!=nil{return err}
 expected,err:=spool.ReplayGroupMembership(g)
 if err!=nil{return err}
 if count!=t.Selected||!reflect.DeepEqual(expected,t.Members){
  return errors.New("Security pending group release differs from frozen exact membership")
 }
 return nil
}

func(p *CaptureProcessor)clearCompletedGroup()error{
 v,err:=p.loadGroupStage()
 if errors.Is(err,os.ErrNotExist){return nil}
 if err!=nil{return err}
 if v.After.Sequence>p.current.Cursor.Sequence{return nil}
 if v.After!=p.current.Cursor{return errors.New("Security frozen group differs from completed cursor")}
 if p.capacity!=nil{return ficustody.ErrWorkingCapacity}
 if _,err:=os.Lstat(p.pending());!errors.Is(err,os.ErrNotExist){return errors.New("Security group release still pending")}
 return os.Remove(p.groupStagePath())
}

// ProcessNextVerifiedGroup collects a bounded window while the independent
// native subscription keeps capturing. Once a group is frozen, its coverage,
// raw boundaries, exact evidence and spool limits cannot change on retry.
// The single processing owner never admits another group ahead of release.
func(p *CaptureProcessor)ProcessNextVerifiedGroup(ctx context.Context,controller *adaptivework.Controller,
 sample adaptivework.Sample,scopes []GovernedScope,scope string,collector spool.CollectorIdentity,
 coverage func(context.Context)(records.WindowsSecurityCoverageObservation,error))(bool,error){
 if p==nil||!p.verified||ctx==nil||coverage==nil||controller==nil||sample==nil{
  return false,errors.New("Security grouped processing authority missing")
 }
 if err:=ctx.Err();err!=nil{return false,err}
 if err:=readCaptureProcessing(p.path,&p.current);err!=nil{return false,err}
 if err:=p.validateCheckpoint(p.current);err!=nil{return false,err}
 if err:=p.recover();err!=nil{return false,err}
 if err:=p.clearCompletedStage();err!=nil{return false,err}
 if _,err:=os.Lstat(p.stagePath());!errors.Is(err,os.ErrNotExist){
  // Unreleased older preparation cannot be replaced by a new group.
  return p.ProcessNextVerified(ctx,controller,sample,scopes,scope,collector,coverage)
 }
 if err:=p.clearCompletedGroup();err!=nil{return false,err}
 limits,err:=p.replayLimits()
 if err!=nil{return false,err}
 v,err:=p.loadGroupStage()
 fresh:=errors.Is(err,os.ErrNotExist)
 var ends []securitycapture.Cursor
 if fresh{
  v=capturedGroupStage{Version:capturedGroupVersion,Before:p.current.Cursor,After:p.current.Cursor,
   ScopeID:scope,Collector:collector,Limits:limits}
  var deadline time.Time
  groupRecords,groupBytes:=p.groupLimits(limits)
  total:=0
  reader:=p.store.NewOrderedReader(v.After)
  for len(v.Segments)<maxCapturedGroupSegments&&total<groupRecords{
   if err:=ctx.Err();err!=nil{return false,err}
   seg,next,ok,err:=reader.Next()
   if err!=nil{return false,err}
   if !ok{
    if len(v.Segments)==0{return false,nil}
    if p.publicationAge>0||!time.Now().Before(deadline){break}
    timer:=time.NewTimer(100*time.Millisecond)
    select{case <-ctx.Done():timer.Stop();return false,ctx.Err();case <-timer.C:}
    continue
   }
   if len(v.Segments)>0&&(next.Bytes-v.Before.Bytes>groupBytes||
    total+len(seg.Batch.Events)>groupRecords){break}
   if deadline.IsZero(){
    delay:=capturedGroupDelay
    if p.publicationAge>0{delay=p.publicationAge}
    deadline=time.Now().Add(delay)
   }
   prepared,err:=PrepareCapturedSecuritySegment(ctx,controller,sample,seg,scopes)
   if err!=nil{return false,err}
   v.Segments=append(v.Segments,prepared)
   v.After=next
   ends=append(ends,next)
   total+=prepared.SourceMatchingEvents
   if !time.Now().Before(deadline){break}
  }
  v.Coverage,err=coverage(ctx)
  if err!=nil{return false,err}
  v.WrittenAt=formatCanonicalTime(time.Now())
  if p.processingBudget!=0{
   v,err=fitSecurityProcessingGroup(v,ends,p.processingBudget)
   if err!=nil{return false,err}
  }else{
   g,_,err:=v.replay()
   if err!=nil{return false,err}
   if _,err:=spool.ReplayGroupMembership(g);err!=nil{return false,err}
  }
  if err:=ctx.Err();err!=nil{return false,err}
 }else if err!=nil{return false,err}
 if v.Before!=p.current.Cursor||v.ScopeID!=scope||v.Collector!=collector||v.Limits!=limits{
  return false,errors.New("Security group frozen source or publication policy differs")
 }
 // The fresh candidate was just read through a verified ordered chain.
 // A previously frozen candidate requires an independent source check.
 // Both paths still perform the durable pending recovery verification
 // before advancing the processing checkpoint or releasing evidence.
 if !fresh{if err:=p.verifyGroupSource(v);err!=nil{return false,err}}
 v,members,selected,err:=admitSecurityCandidate(ctx,v,ends,fresh,p.publishFrozenGroup)
 if err!=nil{return false,err}
 if err:=ctx.Err();err!=nil{return false,err}
 t:=captureProcessingTransaction{Version:captureProcessingVersion,Before:p.current,
  After:captureProcessingCheckpoint{captureProcessingVersion,p.current.AnchorSHA256,v.After},
  Members:members,Selected:selected,GroupSegments:len(v.Segments)}
 // Source verification is performed once from the durable frozen group
 // during recover(), before checkpoint advancement or release.
 if err:=p.validateTransactionMembership(t);err!=nil{return false,err}
 if err:=p.writeProcessing(p.pending(),t,captureProcessingLimit);err!=nil{return false,err}
 if err:=p.recover();err!=nil{return false,err}
 if err:=p.clearCompletedGroup();err!=nil{return false,err}
 return true,nil
}


var errSecurityProcessingBudget=errors.New("Security source segment exceeds protected processing budget; durable bookmark retained")

// The processing allowance must cover frozen preparation, every replay
// batch peak, release, pending, checkpoint replacement and retention
// receipt. Reduce only a never-published candidate. Once frozen, exact
// membership is immutable. Ordinary capacity pressure cannot change it.
func securityGroupFits(v capturedGroupStage,budget uint64)(bool,error){
 raw,err:=json.Marshal(v)
 if err!=nil{return false,err}
 if len(raw)>capturedStageLimit{return false,nil}
 g,_,err:=v.replay()
 if err!=nil{return false,err}
 peak,err:=spool.ReplayGroupReservationBound(g)
 if errors.Is(err,spool.ErrReplayGroupTooLarge){return false,nil}
 if err!=nil{return false,err}
 const metadata=uint64(3*captureProcessingLimit)
 if budget<metadata||uint64(len(raw))>budget-metadata{return false,nil}
 return peak<=budget-metadata-uint64(len(raw)),nil
}
func fitSecurityProcessingGroup(v capturedGroupStage,ends []securitycapture.Cursor,budget uint64)(capturedGroupStage,error){
 if len(v.Segments)==0||len(ends)!=len(v.Segments)||ends[len(ends)-1]!=v.After||budget==0{return v,errSecurityProcessingBudget}
 for{
  ok,err:=securityGroupFits(v,budget)
  if err!=nil{return v,err}
  if ok{return v,nil}
  if len(v.Segments)==1{return v,errSecurityProcessingBudget}
  n:=(len(v.Segments)+1)/2
  v.Segments=v.Segments[:n]
  v.After=ends[n-1]
 }
}

// Reserve the entire missing working payload before freezing a new group.
// The lease is settled before the processing checkpoint and release become
// visible to the sender, so no reclaim can race uncommitted accounting.
func(p *CaptureProcessor) publishFrozenGroup(ctx context.Context,v capturedGroupStage,g spool.ReplayGroup,fresh bool)(members []spool.ReleasedBatch,retErr error){
 if p.capacity==nil||p.lane==nil{
  if fresh{if err:=p.writeProcessing(p.groupStagePath(),v,capturedStageLimit);err!=nil{return nil,err}}
  return p.publishReplay(ctx,g)
 }
 if p.lane.HasSpillover(){
  // The original frozen preparation remains on the working volume.
  // Admit the whole payload on exactly one route before writing it.
  return p.lane.PublishRoutedReplayTransaction(ctx,g,func()error{
   if !fresh{return nil}
   return p.writeProcessing(p.groupStagePath(),v,capturedStageLimit)
  })
 }
 peak,err:=p.lane.ReplayOutstandingPeak(g)
 if err!=nil{return nil,p.capacity.Fail(err)}
 if fresh{
  raw,err:=json.Marshal(v);if err!=nil{return nil,err}
  if len(raw)==0||len(raw)>capturedStageLimit||uint64(len(raw))>^uint64(0)-peak{return nil,errors.New("Security group peak exceeds bound")}
  peak+=uint64(len(raw))
 }
 lease,err:=p.capacity.BeginGroup(peak);if err!=nil{return nil,err}
 defer func(){retErr=errors.Join(retErr,lease.Close())}()
 a:=lease.Authority()
 if fresh{
  if err:=p.writeProcessingWith(p.groupStagePath(),v,capturedStageLimit,&a);err!=nil{return nil,err}
 }
 return p.lane.PublishReplayReserved(ctx,g,spool.BatchCapacityAuthority{Reserve:a.Reserve,Poison:a.Poison})
}

// Reduce only a never-frozen group whose complete initial reservation
// was explicitly denied. Recovery of a durable group is immutable.
func admitSecurityCandidate(ctx context.Context,v capturedGroupStage,ends []securitycapture.Cursor,fresh bool,attempt func(context.Context,capturedGroupStage,spool.ReplayGroup,bool)([]spool.ReleasedBatch,error))(capturedGroupStage,[]spool.ReleasedBatch,int,error){
 if ctx==nil||attempt==nil||len(v.Segments)==0||fresh&&len(ends)<len(v.Segments){return v,nil,0,ficustody.ErrAccountingAccess}
 for{
  if err:=ctx.Err();err!=nil{return v,nil,0,err}
  g,selected,err:=v.replay()
  if err!=nil{return v,nil,0,err}
  members,err:=attempt(ctx,v,g,fresh)
  if err==nil{return v,members,selected,nil}
  if !fresh||!ficustody.IsCapacityDenial(err)||len(v.Segments)==1{return v,nil,0,err}
  n:=(len(v.Segments)+1)/2
  v.Segments=v.Segments[:n]
  v.After=ends[n-1]
 }
}
