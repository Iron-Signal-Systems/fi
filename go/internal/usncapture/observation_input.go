// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

import (
 "context"
 "path/filepath"
 "reflect"
)

// ObservationInput retains the selected original evidence for one group.
// The only archive constructor accepts decoded, authority-admitted archive
// evidence. The caller must perform native custody validation first.
// An archive error must never be treated as absence by the source selector.
type ObservationInput struct{
 Segments []Segment
 archived *ArchivedObservationGroup
}
func NewArchivedObservationInput(group ArchivedObservationGroup)ObservationInput{
 return ObservationInput{Segments:group.Segments,archived:&group}
}
func ReadWorkingObservationInput(dir string,before Cursor)(ObservationInput,error){
 group,err:=ReadCommittedObservationGroup(dir,before)
 if err!=nil||len(group)==0{return ObservationInput{},err}
 // Snapshot the original history under the caller's cleanup guard.
 // A subsequent authority transfer may retire the working paths;
 // the already-read exact group remains independently verifiable.
 snapshot:=ArchivedObservationGroup{Segments:group}
 for _,seg:=range group{
  stored,err:=readHistoryFile(historyPath(dir,seg))
  if err!=nil{return ObservationInput{},err}
  if !archiveHistoryValid(before,seg,stored){return ObservationInput{},ErrCorrupt}
  snapshot.history=append(snapshot.history,stored)
 }
 return NewArchivedObservationInput(snapshot),nil
}

// ObservationInputReader is owned by a single observation lane. Retain at
// most the current group, so the same evidence route supplies directory
// history and the private checkpoint. Do not use a stale input after an
// error or after selecting the next interval.
type ObservationInputReader struct{
 Read func(Cursor)(ObservationInput,error)
 current ObservationInput
}
func(r *ObservationInputReader)Next(before Cursor)([]Segment,error){
 if r==nil||r.Read==nil{return nil,ErrConflict}
 r.current=ObservationInput{}
 input,err:=r.Read(before)
 if err!=nil{return nil,err}
 r.current=input
 return input.Segments,nil
}
func(r *ObservationInputReader)AcceptHistory(h *DirectoryHistoryIndex,seg Segment)error{
 if r==nil||h==nil||!r.contains(seg){return ErrConflict}
 if r.current.archived!=nil{return h.AcceptArchivedSegment(*r.current.archived,seg)}
 return h.AcceptCommittedSegment(seg)
}


// Reconstruct the observer's history only as far as its recovered durable
// cursor. Do not scan the outstanding observation backlog at startup.
// The source selector must retain the native cleanup lease while reading.
func OpenObservationHistoryAtCursor(ctx context.Context,source string,anchor,target Cursor,floor *DirectoryHistoryFloor,reader *ObservationInputReader)(*DirectoryHistoryIndex,error){
 if ctx==nil||reader==nil||!filepath.IsAbs(source)||!sameIdentity(anchor,target)||!cursorAtOrBefore(anchor.NextUSN,target.NextUSN){return nil,ErrConflict}
 if err:=validateCursor(target);err!=nil{return nil,err}
 h,err:=newDirectoryFloorIndex(source,anchor,floor)
 if err!=nil{return nil,err}
 h.readOnly=true
 cursor:=anchor
 if floor!=nil{cursor=floor.After}
 if !cursorAtOrBefore(cursor.NextUSN,target.NextUSN){return nil,ErrConflict}
 defer func(){reader.current=ObservationInput{}}()
 for cursor!=target{
  if err:=ctx.Err();err!=nil{return nil,err}
  group,err:=reader.Next(cursor)
  if err!=nil{return nil,err}
  if len(group)==0||len(group)>MaxPublicationGroupSegments{return nil,ErrGap}
  for _,seg:=range group{
   if !matchesBatch(cursor,seg.Batch)||seg.Batch.StartUSN!=cursor.NextUSN||seg.Batch.NextUSN==cursor.NextUSN||
     !cursorAtOrBefore(cursor.NextUSN,seg.Batch.NextUSN)||!cursorAtOrBefore(seg.Batch.NextUSN,target.NextUSN){return nil,ErrConflict}
   if err:=reader.AcceptHistory(h,seg);err!=nil{return nil,err}
   cursor.NextUSN=seg.Batch.NextUSN
  }
 }
 return h,nil
}

// Validate the selected group against its snapshot before any history
// mutation. The caller retains one group, never the entire backlog.
func(r *ObservationInputReader)contains(seg Segment)bool{
 for _,s:=range r.current.Segments{if s.Batch.StartUSN==seg.Batch.StartUSN{return reflect.DeepEqual(s,seg)}}
 return false
}
