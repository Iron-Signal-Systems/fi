// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

import (
 "context"
 "encoding/json"
 "errors"
 "path/filepath"
 "reflect"
 "sort"
 "strconv"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

// ObservationArchiveRetirement binds the independent observation receipt
// and verified sender custody to a compact history boundary. This is
// eligibility evidence, not a deletion permission or source cursor.
type ObservationArchiveRetirement struct {
 Version string
 PriorSHA256 string
 ProtectedReceiptSHA256 string
 Archive ObservationArchiveWitness
 ObservationReceiptSHA256 string
 ObservationCustodySHA256 string
 ObservationMembers int
 History DirectoryHistoryFloor
 SHA256 string
}

func observationArchiveRetirementDigest(r ObservationArchiveRetirement)(string,error){
 r.SHA256=""
 raw,err:=json.Marshal(r)
 if err!=nil||len(raw)>maxBoundedRetirementBytes-128{return "",errors.Join(err,ErrCapacity)}
 return retentionHash(raw),nil
}

func ValidateObservationArchiveRetirement(r ObservationArchiveRetirement,anchor Cursor)error{
 w:=r.Archive
 if r.Version!="fi-usn-observation-archive-retirement/1"||w.Version!=observationArchiveVersion||
  !sameIdentity(anchor,w.Before)||!sameIdentity(anchor,w.After)||
  !cursorAtOrBefore(anchor.NextUSN,w.Before.NextUSN)||!cursorAtOrBefore(w.Before.NextUSN,w.After.NextUSN)||w.Before==w.After||
  w.Bytes==0||w.Bytes>maxObservationArchiveEncodedBytes||!validCaptureSHA256(w.SHA256)||!validCaptureSHA256(w.SourceReceiptSHA256)||
  !validCaptureSHA256(r.ProtectedReceiptSHA256)||!validCaptureSHA256(r.ObservationReceiptSHA256)||
  (anchor==w.Before)!=(r.PriorSHA256=="")||r.PriorSHA256!=""&&!validCaptureSHA256(r.PriorSHA256)||
  r.ObservationMembers<0||r.ObservationMembers>spool.MaxCheckpointReleaseMembers||
  (r.ObservationMembers==0&&r.ObservationCustodySHA256!="")||(r.ObservationMembers>0&&!validCaptureSHA256(r.ObservationCustodySHA256)){
  return ErrCorrupt
 }
 if err:=ValidateDirectoryHistoryFloor(r.History);err!=nil{return err}
 if r.History.Original!=anchor||r.History.After!=w.After{return ErrConflict}
 digest,err:=observationArchiveRetirementDigest(r)
 if err!=nil||digest!=r.SHA256{return errors.Join(err,ErrCorrupt)}
 return nil
}

// PrepareObservationArchiveRetirement requires a pinned, independently
// verified protected archive. The raw source files are not needed. An
// observer cursor alone is insufficient: verify the exact committed
// source and observation receipts, then sender custody of every member.
// A zero-member observation requires a genuine validated no-work receipt.
func PrepareObservationArchiveRetirement(ctx context.Context,source,state string,anchor Cursor,prior *ObservationArchiveRetirement,w ObservationArchiveWitness,protectedReceipt string,payload []byte,verify RetentionCustodyVerifier)(ObservationArchiveRetirement,bool,error){
 var zero ObservationArchiveRetirement
 if ctx==nil||verify==nil||!filepath.IsAbs(source)||!filepath.IsAbs(state)||pathsOverlap(source,state)||!validCaptureSHA256(protectedReceipt){return zero,false,ErrRetentionNotAuthorized}
 if err:=ctx.Err();err!=nil{return zero,false,err}
 before:=anchor
 var floor *DirectoryHistoryFloor
 var priorSHA,chain string
 if prior!=nil{
  if err:=ValidateObservationArchiveRetirement(*prior,anchor);err!=nil{return zero,false,err}
  before=prior.Archive.After
  floor=&prior.History
  priorSHA=prior.SHA256
  chain=prior.History.SourceChainSHA256
 }
 if before!=w.Before{return zero,false,ErrConflict}
 observed,err:=readCursor(filepath.Join(state,observationCursorName))
 if err!=nil{return zero,false,err}
 if !sameIdentity(anchor,observed)||!cursorAtOrBefore(before.NextUSN,observed.NextUSN){return zero,false,ErrConflict}
 if !cursorAtOrBefore(w.After.NextUSN,observed.NextUSN){return zero,false,nil}
 processed,err:=readCursor(filepath.Join(source,processedName))
 if err!=nil{return zero,false,err}
 if !sameIdentity(anchor,processed)||!cursorAtOrBefore(observed.NextUSN,processed.NextUSN){return zero,false,ErrConflict}
 archived,err:=DecodeObservationArchive(ctx,payload,w,before)
 if err!=nil{return zero,false,err}
 src,err:=retentionSourceReceipt(source,before)
 if err!=nil{return zero,false,err}
 if src.SHA256!=w.SourceReceiptSHA256||!reflect.DeepEqual(src.Intent.Intervals,groupIDs(archived.Segments)){return zero,false,ErrCorrupt}
 l:=IndependentObservationCheckpoint{state:state,source:source,cursor:before}
 var obs independentObservationReceipt
 if err:=readGroupJSON(l.receiptPath(before.NextUSN),&obs);err!=nil{return zero,false,err}
 if err:=validateIndependentObservationReceipt(obs,before);err!=nil{return zero,false,err}
 var intent groupIntent
 if err:=readGroupJSON(l.intentPath(before.NextUSN),&intent);err!=nil{return zero,false,err}
 if !reflect.DeepEqual(intent,src.Intent)||!reflect.DeepEqual(obs.Intent,intent){return zero,false,ErrCorrupt}
 var custody string
 if len(obs.Members)>0{
  proof,err:=verify(ctx,RetentionObservationLane,append([]spool.ReleasedBatch(nil),obs.Members...))
  if err!=nil{return zero,false,err}
  if !proof.Complete{
   if proof.ProofSHA256!=""{return zero,false,ErrCorrupt}
   return zero,false,nil
  }
  if !validCaptureSHA256(proof.ProofSHA256){return zero,false,ErrCorrupt}
  custody=proof.ProofSHA256
 }
 h,err:=newDirectoryFloorIndex(source,anchor,floor)
 if err!=nil{return zero,false,err}
 h.readOnly=true
 for _,seg:=range archived.Segments{
  if err:=ctx.Err();err!=nil{return zero,false,err}
  if err:=h.AcceptArchivedSegment(archived,seg);err!=nil{return zero,false,err}
 }
 next:=DirectoryHistoryFloor{Version:"fi-usn-directory-history-floor/1",Original:anchor,After:w.After,SourceChainSHA256:retentionChain(chain,src.SHA256),Edges:[]DirectoryHistoryFloorEdge{}}
 for id,transitions:=range h.transitions{
  if len(transitions)==0{continue}
  last:=transitions[len(transitions)-1]
  next.Edges=append(next.Edges,DirectoryHistoryFloorEdge{Directory:id,Parent:last.parent,USN:strconv.FormatUint(last.usn,10),Known:last.known})
 }
 sort.Slice(next.Edges,func(i,j int)bool{return directoryFloorKey(next.Edges[i].Directory)<directoryFloorKey(next.Edges[j].Directory)})
 next.SHA256,err=directoryFloorDigest(next)
 if err!=nil{return zero,false,err}
 r:=ObservationArchiveRetirement{Version:"fi-usn-observation-archive-retirement/1",PriorSHA256:priorSHA,ProtectedReceiptSHA256:protectedReceipt,Archive:w,ObservationReceiptSHA256:obs.SHA256,ObservationCustodySHA256:custody,ObservationMembers:len(obs.Members),History:next}
 r.SHA256,err=observationArchiveRetirementDigest(r)
 if err!=nil{return zero,false,err}
 if err:=ValidateObservationArchiveRetirement(r,anchor);err!=nil{return zero,false,err}
 if err:=ctx.Err();err!=nil{return zero,false,err}
 return r,true,nil
}

// Apply only a native-authority-admitted compact history boundary. This
// never advances the private cursor; it suppresses releases whose sender
// custody was proved before archival reclamation.
func(l *IndependentObservationCheckpoint)AdoptCompletedArchiveRetirement(r ObservationArchiveRetirement,anchor Cursor)error{
 if l==nil||l.capacity==nil||!sameIdentity(anchor,l.cursor){return ErrRetentionNotAuthorized}
 if err:=ValidateObservationArchiveRetirement(r,anchor);err!=nil{return err}
 if !cursorAtOrBefore(r.Archive.After.NextUSN,l.cursor.NextUSN){return ErrConflict}
 if l.cleanupBoundary!=""{
  if !cursorAtOrBefore(l.cleanupBoundary,r.Archive.After.NextUSN){return ErrConflict}
  if l.cleanupBoundary==r.Archive.After.NextUSN{
   if l.cleanupSHA256!=r.SHA256{return ErrConflict}
   return nil
  }
 }
 l.cleanupBoundary=r.Archive.After.NextUSN
 l.cleanupSHA256=r.SHA256
 return nil
}
