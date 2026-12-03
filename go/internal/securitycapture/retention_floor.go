// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package securitycapture

import (
 "context"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "reflect"
 "strings"
)

const securityRetentionFloorName="retention-floor.json"
const securityRetentionFloorVersion="fi-security-retention-floor/1"
const maxRetentionFloorBytes=4<<20
const maxRetentionSegments=96

type retiredSecurityFile struct{
 Sequence uint64
 Name,SHA256,SegmentSHA256 string
 Bytes uint64
}

type retentionFloor struct{
 Version string
 Initial,Before,After Cursor
 AuthorityReceiptSHA256,HistorySHA256 string
 Files []retiredSecurityFile
 SHA256 string
}

// RawCustodyProof is supplied by a trusted, authenticated retention owner.
// It must establish exact lossless preservation of ALL original captured
// XML, including ignored events, or an explicitly approved omission policy.
// Merely proving derived-event batch delivery is insufficient. The result
// binds the original group and durable authority receipt. No receiver ACK
// is required when compressed custody already preserves the evidence.
type RawCustodyProof func(context.Context,Cursor,Cursor,[]Segment)(receiptSHA256 string,complete bool,err error)

func retentionSHAValid(value string)bool{
 raw,err:=hex.DecodeString(value)
 return err==nil&&len(raw)==32&&strings.ToLower(value)==value
}
func retentionDigest(f retentionFloor)(string,error){
 f.SHA256=""
 raw,err:=json.Marshal(f)
 if err!=nil{return "",err}
 return digest(raw),nil
}
func validRetentionCursor(c Cursor)bool{
 if !retentionSHAValid(c.SHA256)||c.Bytes==0{return false}
 if c.Sequence==0&&c.BookmarkXML==""{return c.RecordID==0&&c.Records==0}
 id,err:=bookmarkID(c.BookmarkXML)
 return err==nil&&id==c.RecordID
}
func validateRetentionFloor(f retentionFloor,initial Cursor)error{
 if f.Version!=securityRetentionFloorVersion||f.Initial!=initial||!validRetentionCursor(f.Before)||!validRetentionCursor(f.After)||
  f.Before.Sequence<initial.Sequence||f.After.Sequence<=f.Before.Sequence||
  f.After.Sequence-f.Before.Sequence!=uint64(len(f.Files))||len(f.Files)==0||len(f.Files)>maxRetentionSegments||
  f.Before.Bytes<initial.Bytes||f.After.Bytes<=f.Before.Bytes||f.After.Records<=f.Before.Records||f.After.RecordID<=f.Before.RecordID||
  !retentionSHAValid(f.AuthorityReceiptSHA256)||!retentionSHAValid(f.HistorySHA256){return ErrCorrupt}
 if f.Before.Sequence==0&&f.Before!=initial{return ErrCorrupt}
 for i,file:=range f.Files{
  seq:=f.Before.Sequence+uint64(i)+1
  name:=segmentName(seq)
  if file.Sequence!=seq||(file.Name!=name&&file.Name!=name+".gz")||
   !retentionSHAValid(file.SHA256)||!retentionSHAValid(file.SegmentSHA256)||file.Bytes==0||file.Bytes>MaxSegmentBytes{return ErrCorrupt}
 }
 if f.Files[len(f.Files)-1].SegmentSHA256!=f.After.SHA256{return ErrCorrupt}
 want,err:=retentionDigest(f)
 if err!=nil||want!=f.SHA256{return ErrCorrupt}
 return nil
}
func loadRetentionFloor(dir string,initial Cursor)(*retentionFloor,uint64,error){
 raw,err:=readBounded(filepath.Join(dir,securityRetentionFloorName),maxRetentionFloorBytes)
 if errors.Is(err,os.ErrNotExist){return nil,0,nil}
 if err!=nil{return nil,0,err}
 var f retentionFloor
 if err:=strictJSON(raw,&f);err!=nil{return nil,0,err}
 if err:=validateRetentionFloor(f,initial);err!=nil{return nil,0,err}
 return &f,uint64(len(raw)),nil
}

func storedFileIdentity(dir string,seg Segment)(retiredSecurityFile,error){
 name:=segmentName(seg.Sequence)
 path:=filepath.Join(dir,name)
 _,a:=os.Lstat(path)
 _,b:=os.Lstat(path+".gz")
 if a==nil&&errors.Is(b,os.ErrNotExist){}else if b==nil&&errors.Is(a,os.ErrNotExist){name+=".gz"}else{return retiredSecurityFile{},ErrCorrupt}
 raw,err:=readBounded(filepath.Join(dir,name),MaxSegmentBytes)
 if err!=nil{return retiredSecurityFile{},err}
 return retiredSecurityFile{Sequence:seg.Sequence,Name:name,SHA256:digest(raw),SegmentSHA256:seg.SHA256,Bytes:uint64(len(raw))},nil
}

// Cleanup is limited to exact encoded file bytes recorded before durable
// floor publication. Missing files are allowed only during floor replay.
// A different encoding of a retired segment is not accepted.
func cleanupRetiredFiles(dir string,f retentionFloor,remove func(string,uint64)error)error{
 for _,file:=range f.Files{
  path:=filepath.Join(dir,file.Name)
  alternate:=filepath.Join(dir,segmentName(file.Sequence))
  if alternate==path{alternate+=".gz"}
  if _,err:=os.Lstat(alternate);!errors.Is(err,os.ErrNotExist){return ErrCorrupt}
  raw,err:=readBounded(path,MaxSegmentBytes)
  if errors.Is(err,os.ErrNotExist){continue}
  if err!=nil{return err}
  if uint64(len(raw))!=file.Bytes||digest(raw)!=file.SHA256{return ErrCorrupt}
  if remove==nil{err=os.Remove(path)}else{err=remove(path,file.Bytes)}
  if err!=nil{return err}
 }
 return nil
}

// ReclaimVerifiedPrefix is an owner-only primitive, not a production
// retention policy. The caller must coordinate with the sole processing
// owner: through is a fully committed processing cursor with no pending
// recovery that needs the retired prefix. Never invoke from capture or
// while holding the capture lock. The raw custody callback is trusted and
// MUST verify conservation, not just membership of selected derived events.
// A crash after floor commit recovers exact cleanup without moving the
// immutable bootstrap anchor or the live subscription bookmark.
func (s *Store) ReclaimVerifiedPrefix(ctx context.Context,through Cursor,proof RawCustodyProof)(uint64,bool,error){
 if s==nil||ctx==nil||proof==nil{return 0,false,errors.New("Security retention requires authenticated raw custody authority")}
 s.retentionMu.Lock()
 defer s.retentionMu.Unlock()
 s.mu.Lock()
 before,high,prior:=s.initial,s.cursor,s.floor
 blocked:=s.poisoned||(s.capacity!=nil&&!s.capacity.RetentionReady())
 s.mu.Unlock()
 if blocked{return 0,false,ErrCorrupt}
 disk,_,err:=loadRetentionFloor(s.dir,s.initial)
 if err!=nil||!reflect.DeepEqual(disk,prior){return 0,false,errors.Join(err,errors.New("Security retention floor requires startup reconciliation"))}
 var reclaimed uint64
 remove:=func(path string,size uint64)error{
  s.mu.Lock()
  defer s.mu.Unlock()
  if s.poisoned||size>s.retainedBytes{return ErrCorrupt}
  if err:=os.Remove(path);err!=nil{return err}
  s.retainedBytes-=size
  reclaimed+=size
  if s.capacity!=nil{
   if _,err:=os.Lstat(path);!errors.Is(err,os.ErrNotExist){s.poisoned=true;return s.capacity.Fail(errors.Join(err,ErrCorrupt))}
   if err:=s.capacity.Credit(size);err!=nil{s.poisoned=true;return s.capacity.Fail(err)}
  }
  return nil
 }
 history:=""
 if prior!=nil{
  if err:=cleanupRetiredFiles(s.dir,*prior,remove);err!=nil{return reclaimed,false,err}
  before=prior.After
  history=prior.HistorySHA256
 }
 if through==before{return reclaimed,false,nil}
 if through.Sequence<=before.Sequence||through.Sequence>high.Sequence||through.Sequence-before.Sequence>maxRetentionSegments{return reclaimed,false,ErrCorrupt}
 f:=retentionFloor{Version:securityRetentionFloorVersion,Initial:s.initial,Before:before,After:through}
 pos:=before
 var segments []Segment
 var bytesRead uint64
 for pos.Sequence<through.Sequence{
  if err:=ctx.Err();err!=nil{return reclaimed,false,err}
  seg,next,ok,err:=s.ReadNext(pos)
  if err!=nil||!ok{return reclaimed,false,errors.Join(err,ErrCorrupt)}
  // Bound the retained in-memory original window. This matches the
  // production grouped processing window, not the entire raw queue.
  if next.Bytes<pos.Bytes||next.Bytes-pos.Bytes>uint64(MaxSegmentBytes)-bytesRead{return reclaimed,false,ErrCapacity}
  bytesRead+=next.Bytes-pos.Bytes
  file,err:=storedFileIdentity(s.dir,seg)
  if err!=nil{return reclaimed,false,err}
  f.Files=append(f.Files,file)
  segments=append(segments,seg)
  pos=next
 }
 if pos!=through{return reclaimed,false,ErrCorrupt}
 receipt,complete,err:=proof(ctx,before,through,segments)
 if err!=nil||!complete{return reclaimed,false,err}
 if !retentionSHAValid(receipt){return reclaimed,false,errors.New("Security raw custody receipt digest missing")}
 f.AuthorityReceiptSHA256=receipt
 f.HistorySHA256=digest([]byte("FI-Security-retired-history/1:"+history+":"+receipt+":"+through.SHA256))
 f.SHA256,err=retentionDigest(f)
 if err!=nil{return reclaimed,false,err}
 if err:=validateRetentionFloor(f,s.initial);err!=nil{return reclaimed,false,err}
 raw,err:=json.Marshal(f)
 if err!=nil||len(raw)>maxRetentionFloorBytes{return reclaimed,false,errors.Join(err,ErrCapacity)}
 if err:=ctx.Err();err!=nil{return reclaimed,false,err}
 s.mu.Lock()
 if s.poisoned||s.retainedBytes>s.maxBytes||uint64(len(raw))>s.maxBytes-s.retainedBytes{
  s.mu.Unlock();return reclaimed,false,ErrCapacity
 }
 // Reserve the full new floor while the previous copy still exists.
 var finish func()error
 if s.capacity!=nil{
  finish,err=s.capacity.BeginReplacement(s.floorBytes,uint64(len(raw)))
  if err!=nil{s.mu.Unlock();return reclaimed,false,err}
 }
 fail:=func(err error)error{
  s.poisoned=true
  if s.capacity!=nil{return s.capacity.Fail(err)}
  return err
 }
 if err:=writeRetentionFloor(filepath.Join(s.dir,securityRetentionFloorName),raw);err!=nil{
  err=fail(err);s.mu.Unlock();return reclaimed,false,err
 }
 if finish!=nil{
  if err:=finish();err!=nil{err=fail(err);s.mu.Unlock();return reclaimed,false,err}
 }
 s.retainedBytes=s.retainedBytes-s.floorBytes+uint64(len(raw))
 s.floorBytes=uint64(len(raw))
 s.floor=&f
 s.mu.Unlock()
 if err:=cleanupRetiredFiles(s.dir,f,remove);err!=nil{return reclaimed,true,err}
 return reclaimed,true,nil
}

func writeRetentionFloor(path string,raw []byte)error{
 f,err:=os.CreateTemp(filepath.Dir(path),".security-capture-*.tmp")
 if err!=nil{return err}
 defer os.Remove(f.Name())
 n,err:=f.Write(raw)
 if err!=nil||n!=len(raw){_ =f.Close();return errors.Join(err,fmt.Errorf("short Security retention floor write"))}
 if err:=errors.Join(f.Sync(),f.Close());err!=nil{return err}
 return replaceRetentionFloor(f.Name(),path)
}
