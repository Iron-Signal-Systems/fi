// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package securitycapture

import(
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "os"
 "path/filepath"
)

// WorkingCleanup is a compact authority-owned checkpoint for temporary
// capture storage. FI's existing selected-event publication and coverage
// policy is unchanged. It is not a new wire format or a retention policy.
type WorkingCleanup struct{
 Floor retentionFloor
 RemovedBytes uint64
 ReceiptFileSHA256 string `json:",omitempty"`
 ReceiptFileBytes uint64 `json:",omitempty"`
 ReleaseFileSHA256 string `json:",omitempty"`
 ReleaseFileBytes uint64 `json:",omitempty"`
 SHA256 string
}
type WorkingFile struct{Name,SHA256 string;Bytes uint64}
func(r WorkingCleanup)After()Cursor{return r.Floor.After}
func(r WorkingCleanup)Files()[]WorkingFile{
 out:=make([]WorkingFile,0,len(r.Floor.Files))
 for _,f:=range r.Floor.Files{out=append(out,WorkingFile{f.Name,f.SHA256,f.Bytes})}
 return out
}
func(r WorkingCleanup)hash()(string,error){
 r.SHA256=""
 raw,err:=json.Marshal(r)
 if err!=nil{return "",err}
 return digest(raw),nil
}
func(r WorkingCleanup)validate(initial Cursor)error{
 if err:=validateRetentionFloor(r.Floor,initial);err!=nil{return err}
 if r.ReceiptFileSHA256==""&&r.ReceiptFileBytes!=0||r.ReceiptFileSHA256!=""&&(!retentionSHAValid(r.ReceiptFileSHA256)||r.ReceiptFileBytes==0||r.ReceiptFileBytes>8<<20){return ErrCorrupt}
 if r.ReleaseFileSHA256==""&&r.ReleaseFileBytes!=0||r.ReleaseFileSHA256!=""&&(!retentionSHAValid(r.ReleaseFileSHA256)||r.ReleaseFileBytes==0||r.ReleaseFileBytes>4<<20||r.ReceiptFileSHA256==""){return ErrCorrupt}
 var n uint64
 for _,f:=range r.Floor.Files{if f.Bytes>^uint64(0)-n{return ErrCorrupt};n+=f.Bytes}
 if r.RemovedBytes<n||(r.Floor.Before==initial&&r.RemovedBytes!=n){return ErrCorrupt}
 h,err:=r.hash()
 if err!=nil||h!=r.SHA256{return errors.Join(err,ErrCorrupt)}
 return nil
}
func ReadWorkingAnchor(dir string,anchor Anchor)(Cursor,error){
 raw,err:=readBounded(filepath.Join(dir,"anchor.json"),2*MaxEventBytes)
 if err!=nil{return Cursor{},err}
 var actual Anchor
 if err:=strictJSON(raw,&actual);err!=nil||actual!=anchor{return Cursor{},ErrCorrupt}
 canonical,err:=json.Marshal(anchor)
 if err!=nil||!bytes.Equal(canonical,raw){return Cursor{},ErrCorrupt}
 if err:=validateAnchor(anchor);err!=nil{return Cursor{},err}
 c:=Cursor{BookmarkXML:anchor.BookmarkXML,SHA256:digest(raw),Bytes:uint64(len(raw))}
 if anchor.BookmarkXML!=""{c.RecordID,err=bookmarkID(anchor.BookmarkXML)}
 return c,err
}
func(r WorkingCleanup)Encoded()([]byte,error){
 if err:=r.validate(r.Floor.Initial);err!=nil{return nil,err}
 raw,err:=json.Marshal(r)
 if err!=nil||len(raw)>maxRetentionFloorBytes{return nil,errors.Join(err,ErrCapacity)}
 return raw,nil
}
func ReadWorkingCleanup(dir string,anchor Anchor,path string)(*WorkingCleanup,error){
 initial,err:=ReadWorkingAnchor(dir,anchor)
 if err!=nil{return nil,err}
 raw,err:=readBounded(path,maxRetentionFloorBytes)
 if errors.Is(err,os.ErrNotExist){return nil,nil}
 if err!=nil{return nil,err}
 var r WorkingCleanup
 if err:=strictJSON(raw,&r);err!=nil{return nil,err}
 canonical,err:=r.Encoded()
 if err!=nil||!bytes.Equal(raw,canonical){return nil,errors.Join(err,ErrCorrupt)}
 if err:=r.validate(initial);err!=nil{return nil,err}
 return &r,nil
}
func(r WorkingCleanup)Remaining(dir string)([]WorkingFile,error){
 var out []WorkingFile
 for _,f:=range r.Floor.Files{
  path:=filepath.Join(dir,f.Name)
  alternate:=filepath.Join(dir,segmentName(f.Sequence))
  if alternate==path{alternate+=".gz"}
  if _,err:=os.Lstat(alternate);!errors.Is(err,os.ErrNotExist){return nil,ErrCorrupt}
  raw,err:=readBounded(path,MaxSegmentBytes)
  if errors.Is(err,os.ErrNotExist){continue}
  if err!=nil{return nil,err}
  if uint64(len(raw))!=f.Bytes||digest(raw)!=f.SHA256{return nil,ErrCorrupt}
  out=append(out,WorkingFile{f.Name,f.SHA256,f.Bytes})
 }
 return out,nil
}
func(r WorkingCleanup)requireAbsent(dir string)error{
 files,err:=r.Remaining(dir)
 if err!=nil||len(files)!=0{return errors.Join(err,ErrCorrupt)}
 return nil
}

// PrepareWorkingCleanup reads one already processed group and invokes
// the existing sender coverage proof. Only the authority may publish the
// resulting checkpoint or remove its exact files. No data is written here.
func PrepareWorkingCleanup(ctx context.Context,dir string,anchor Anchor,prior *WorkingCleanup,before,through Cursor,proof RawCustodyProof)(WorkingCleanup,bool,error){
 var zero WorkingCleanup
 if ctx==nil||proof==nil{return zero,false,ErrCorrupt}
 initial,err:=ReadWorkingAnchor(dir,anchor)
 if err!=nil{return zero,false,err}
 history:=""
 var cumulative uint64
 if prior!=nil{
  if err:=prior.validate(initial);err!=nil{return zero,false,err}
  if err:=prior.requireAbsent(dir);err!=nil{return zero,false,err}
  if before!=prior.After(){return zero,false,ErrCorrupt}
  history=prior.Floor.HistorySHA256
  cumulative=prior.RemovedBytes
 }else if before!=initial{return zero,false,ErrCorrupt}
 if through==before{return zero,false,nil}
 if through.Sequence<=before.Sequence||through.Sequence-before.Sequence>maxRetentionSegments||through.Bytes<=before.Bytes||through.Bytes-before.Bytes>MaxSegmentBytes{return zero,false,ErrCorrupt}
 f:=retentionFloor{Version:securityRetentionFloorVersion,Initial:initial,Before:before,After:through}
 pos:=before
 var segments []Segment
 for pos.Sequence<through.Sequence{
  if err:=ctx.Err();err!=nil{return zero,false,err}
  raw,_,err:=readStoredSegment(dir,pos.Sequence+1)
  if err!=nil{return zero,false,err}
  var seg Segment
  if err:=strictJSON(raw,&seg);err!=nil{return zero,false,err}
  next,err:=advance(pos,seg,uint64(len(raw)))
  if err!=nil||next.Bytes>through.Bytes{return zero,false,errors.Join(err,ErrCorrupt)}
  file,err:=storedFileIdentity(dir,seg)
  if err!=nil||file.Bytes>^uint64(0)-cumulative{return zero,false,errors.Join(err,ErrCorrupt)}
  cumulative+=file.Bytes
  f.Files=append(f.Files,file)
  segments=append(segments,seg)
  pos=next
 }
 if pos!=through{return zero,false,ErrCorrupt}
 receipt,complete,err:=proof(ctx,before,through,segments)
 if err!=nil||!complete{return zero,false,err}
 if !retentionSHAValid(receipt){return zero,false,ErrCorrupt}
 f.AuthorityReceiptSHA256=receipt
 f.HistorySHA256=digest([]byte("FI-Security-retired-history/1:"+history+":"+receipt+":"+through.SHA256))
 f.SHA256,err=retentionDigest(f)
 if err!=nil{return zero,false,err}
 r:=WorkingCleanup{Floor:f,RemovedBytes:cumulative}
 r.SHA256,err=r.hash()
 if err!=nil{return zero,false,err}
 return r,true,r.validate(initial)
}
func OpenExistingCompressedAtWorkingCleanup(dir string,anchor Anchor,maxBytes uint64,r *WorkingCleanup)(*Store,error){
 return openWithWorkingCleanup(dir,anchor,maxBytes,false,true,r,true)
}
// AdoptWorkingCleanup changes only in-memory occupancy; the authority
// already returned physical capacity. The single processing owner calls
// this under the cleanup read guard before any next-group source reads.
func(s *Store)AdoptWorkingCleanup(r WorkingCleanup,processed Cursor)error{
 if s==nil{return ErrCorrupt}
 if err:=r.validate(s.initial);err!=nil{return err}
 if processed.Sequence<r.After().Sequence||processed.Sequence==r.After().Sequence&&processed!=r.After(){return ErrCorrupt}
 if err:=r.requireAbsent(s.dir);err!=nil{return err}
 s.mu.Lock()
 defer s.mu.Unlock()
 if s.poisoned||r.After().Sequence>s.cursor.Sequence{return ErrCorrupt}
 if s.cleanupSHA==r.SHA256{return nil}
 if s.floor!=nil&&r.Floor.Before.Sequence<s.floor.After.Sequence{return ErrCorrupt}
 if r.RemovedBytes<=s.cleanupBytes||r.RemovedBytes-s.cleanupBytes>s.retainedBytes{return ErrCorrupt}
 s.retainedBytes-=r.RemovedBytes-s.cleanupBytes
 floor:=r.Floor
 s.floor=&floor
 s.cleanupBytes=r.RemovedBytes
 s.cleanupSHA=r.SHA256
 return nil
}

// BindRetentionReceiptFile seals the exact canonical processing receipt
// into the authority's already verified raw retirement decision. This
// makes the receipt independently reclaimable after every raw file in the
// committed interval is absent. The protected floor survives deletion.
func(r WorkingCleanup)BindRetentionReceiptFile(raw []byte)(WorkingCleanup,error){
 if err:=r.validate(r.Floor.Initial);err!=nil{return WorkingCleanup{},err}
 if r.ReceiptFileSHA256!=""||len(raw)==0||len(raw)>8<<20{return WorkingCleanup{},ErrCorrupt}
 r.ReceiptFileSHA256=digest(raw)
 r.ReceiptFileBytes=uint64(len(raw))
 var err error
 r.SHA256,err=r.hash()
 if err!=nil{return WorkingCleanup{},err}
 return r,r.validate(r.Floor.Initial)
}

// BindReleaseFile records the exact canonical release whose entire membership
// was verified in compressed or ACK custody. It survives interrupted cleanup.
func(r WorkingCleanup)BindReleaseFile(sha string,size uint64)(WorkingCleanup,error){
 if err:=r.validate(r.Floor.Initial);err!=nil{return WorkingCleanup{},err}
 if r.ReceiptFileSHA256==""||r.ReleaseFileSHA256!=""||!retentionSHAValid(sha)||size==0||size>4<<20{return WorkingCleanup{},ErrCorrupt}
 r.ReleaseFileSHA256,r.ReleaseFileBytes=sha,size
 var err error
 r.SHA256,err=r.hash()
 if err!=nil{return WorkingCleanup{},err}
 return r,r.validate(r.Floor.Initial)
}
