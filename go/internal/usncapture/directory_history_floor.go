// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package usncapture

import(
 "bytes"
 "encoding/json"
 "errors"
 "os"
 "path/filepath"
 "reflect"
 "sort"
 "strconv"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

// A compact ancestry floor retains the last verified transition per exact
// directory identity, including unknown links. Dropping unknown links would
// change subsequent delete/rename classification. No current NTFS scan may
// establish an edge in this snapshot. Only the authority can authorize its
// publication as part of the original source retirement transaction.
type DirectoryHistoryFloor struct{
 Version string
 Original,After Cursor
 SourceChainSHA256 string
 Edges []DirectoryHistoryFloorEdge
 SHA256 string
}
type DirectoryHistoryFloorEdge struct{
 Directory,Parent records.NTFSObjectIdentity
 USN string
 Known bool
}
const maxDirectoryHistoryFloorBytes=4<<20

func directoryFloorDigest(f DirectoryHistoryFloor)(string,error){
 f.SHA256=""
 raw,err:=json.Marshal(f)
 if err!=nil{return "",err}
 if len(raw)>maxDirectoryHistoryFloorBytes-128{return "",ErrCapacity}
 return retentionHash(raw),nil
}
func directoryFloorKey(id records.NTFSObjectIdentity)string{
 return id.MethodVersion+":"+id.FileReferenceNumber+":"+id.SequenceNumber
}
func ValidateDirectoryHistoryFloor(f DirectoryHistoryFloor)error{
 if f.Version!="fi-usn-directory-history-floor/1"||!sameIdentity(f.Original,f.After)||!cursorAtOrBefore(f.Original.NextUSN,f.After.NextUSN)||f.Original==f.After||!validCaptureSHA256(f.SourceChainSHA256){return ErrCorrupt}
 if err:=validateCursor(f.Original);err!=nil{return err}
 if err:=validateCursor(f.After);err!=nil{return err}
 previous:=""
 for _,e:=range f.Edges{
  if err:=records.ValidateNTFSObjectIdentity(e.Directory);err!=nil{return err}
  if e.Known{if err:=records.ValidateNTFSObjectIdentity(e.Parent);err!=nil{return err}}
  key:=directoryFloorKey(e.Directory)
  if key<=previous{return ErrCorrupt}
  previous=key
  u,err:=strconv.ParseUint(e.USN,10,64)
  if err!=nil||strconv.FormatUint(u,10)!=e.USN||!cursorAtOrBefore(f.Original.NextUSN,e.USN)||!cursorAtOrBefore(e.USN,f.After.NextUSN)||e.USN==f.After.NextUSN{return ErrCorrupt}
 }
 digest,err:=directoryFloorDigest(f)
 if err!=nil||digest!=f.SHA256{return errors.Join(err,ErrCorrupt)}
 return nil
}

func newDirectoryFloorIndex(dir string,anchor Cursor,prior *DirectoryHistoryFloor)(*DirectoryHistoryIndex,error){
 if !filepath.IsAbs(dir){return nil,ErrConflict}
 if err:=validateCursor(anchor);err!=nil{return nil,err}
 h:=&DirectoryHistoryIndex{dir:dir,anchor:anchor,seen:map[string]string{},readWitnesses:map[string]string{},transitions:map[records.NTFSObjectIdentity][]indexedDirectoryTransition{}}
 if prior==nil{return h,nil}
 if err:=ValidateDirectoryHistoryFloor(*prior);err!=nil{return nil,err}
 if prior.Original!=anchor{return nil,ErrConflict}
 for _,e:=range prior.Edges{
  n,_:=strconv.ParseUint(e.USN,10,64)
  h.transitions[e.Directory]=[]indexedDirectoryTransition{{usn:n,parent:e.Parent,known:e.Known}}
 }
 return h,nil
}

// PrepareDirectoryHistoryFloor builds one compact successor from the exact
// committed group, not from the live index (which may be ahead of retirement).
// Every on-disk transition must still be independently reconstructed from
// the raw source. prior is a previously authority-committed floor, never a
// client-supplied arbitrary snapshot. No source files are modified.
func PrepareDirectoryHistoryFloor(dir string,original,before Cursor,prior *DirectoryHistoryFloor)(DirectoryHistoryFloor,error){
 var zero DirectoryHistoryFloor
 if !sameIdentity(original,before){return zero,ErrConflict}
 h,err:=newDirectoryFloorIndex(dir,original,prior)
 if err!=nil{return zero,err}
 chain:=""
 if prior==nil{
  if before!=original{return zero,ErrConflict}
 }else{
  if before!=prior.After{return zero,ErrConflict}
  chain=prior.SourceChainSHA256
 }
 processed,err:=readCursor(filepath.Join(dir,processedName))
 if err!=nil{return zero,err}
 receipt,err:=retentionSourceReceipt(dir,before)
 if err!=nil{return zero,err}
 segments,err:=readExactGroupSegments(dir,before,processed,receipt.Intent)
 if err!=nil{return zero,err}
 after:=before
 for _,seg:=range segments{
  stored,err:=readHistoryFile(historyPath(dir,seg))
  if err!=nil{return zero,err}
  expected,err:=h.buildHistory(seg)
  if err!=nil||!reflect.DeepEqual(stored,expected){return zero,errors.Join(err,ErrCorrupt)}
  if err:=h.applyLocked(stored);err!=nil{return zero,err}
  after.NextUSN=seg.Batch.NextUSN
 }
 if after==before{return zero,ErrConflict}
 f:=DirectoryHistoryFloor{Version:"fi-usn-directory-history-floor/1",Original:original,After:after,SourceChainSHA256:retentionChain(chain,receipt.SHA256),Edges:[]DirectoryHistoryFloorEdge{}}
 for id,history:=range h.transitions{
  if len(history)==0{continue}
  last:=history[len(history)-1]
  f.Edges=append(f.Edges,DirectoryHistoryFloorEdge{Directory:id,Parent:last.parent,USN:strconv.FormatUint(last.usn,10),Known:last.known})
 }
 sort.Slice(f.Edges,func(i,j int)bool{return directoryFloorKey(f.Edges[i].Directory)<directoryFloorKey(f.Edges[j].Directory)})
 f.SHA256,err=directoryFloorDigest(f)
 if err!=nil{return zero,err}
 if err:=ValidateDirectoryHistoryFloor(f);err!=nil{return zero,err}
 return f,nil
}

// Read the compact floor only through the committed retirement witness.
// Canonical encoding and exact digest prevent an unrelated or modified
// history snapshot from becoming authoritative at runtime.
func decodeDirectoryHistoryFloor(raw []byte,want string)(DirectoryHistoryFloor,error){
 var f DirectoryHistoryFloor
 if len(raw)==0||len(raw)>maxDirectoryHistoryFloorBytes||!validCaptureSHA256(want){return f,ErrCorrupt}
 if err:=json.Unmarshal(raw,&f);err!=nil{return f,err}
 canonical,err:=json.Marshal(f)
 if err!=nil||!bytes.Equal(canonical,raw)||f.SHA256!=want{return f,errors.Join(err,ErrCorrupt)}
 return f,ValidateDirectoryHistoryFloor(f)
}

// Replay only post-floor source records. Older history objects may still
// exist during an authority-owned cleanup; they are not replayed twice.
// This helper is deliberately not enabled by ordinary runtime startup
// until the native authority commits and authenticates the retirement floor.
func openDirectoryHistoryAtFloor(dir string,original Cursor,f DirectoryHistoryFloor)(*DirectoryHistoryIndex,error){
 h,err:=newDirectoryFloorIndex(dir,original,&f)
 if err!=nil{return nil,err}
 entries,err:=os.ReadDir(dir)
 if err!=nil{return nil,err}
 names:=[]string{}
 for _,entry:=range entries{
  if len(entry.Name())<=len(historyFilePrefix)||entry.Name()[:len(historyFilePrefix)]!=historyFilePrefix{continue}
  if !entry.Type().IsRegular(){return nil,ErrCorrupt}
  names=append(names,entry.Name())
 }
 sort.Strings(names)
 expectedStart:=f.After.NextUSN
 for _,name:=range names{
  v,err:=readHistoryFile(filepath.Join(dir,name))
  if err!=nil{return nil,err}
  if !historyMatchesAnchor(original,v)||name!=historyFilePrefix+segmentNameMust(v.StartUSN){return nil,ErrCorrupt}
  if cursorAtOrBefore(v.NextUSN,f.After.NextUSN){continue}
  if v.StartUSN!=expectedStart{return nil,ErrGap}
  seg,err:=loadSegmentAt(dir,segmentNameMust(v.StartUSN),original)
  if err!=nil{return nil,err}
  expected,err:=h.buildHistory(seg)
  if err!=nil||!reflect.DeepEqual(expected,v){return nil,errors.Join(err,ErrCorrupt)}
  if err:=h.applyLocked(v);err!=nil{return nil,err}
  expectedStart=v.NextUSN
 }
 return h,nil
}
