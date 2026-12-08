// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package usncapture

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "reflect"
 "strconv"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

const retentionFloorName="retention-floor.json"
const retentionFloorVersion="fi-usn-retention-floor/1"

type retainedFileIdentity struct{
 Name,SHA256 string
 Bytes uint64
}

// Only one full native snapshot is kept. The source receipt chain is a
// cumulative commitment to all retired grouped publication receipts.
// The last group's exact file identities authorize idempotent cleanup.
type retentionFloor struct{
 Version string
 Original,Before,After Cursor
 SourceReceiptSHA256,ObservationReceiptSHA256,SourceChainSHA256 string
 NativeWitnessSHA256,NativeStateSHA256 string
 NativeState json.RawMessage `json:",omitempty"`
 Files []retainedFileIdentity
 SHA256 string
}

func cursorAtOrBefore(a,b string)bool{
 x,e:=strconv.ParseUint(a,10,64);y,f:=strconv.ParseUint(b,10,64)
 return e==nil&&f==nil&&x<=y
}

func retentionHash(raw []byte)string{
 sum:=sha256.Sum256(raw)
 return hex.EncodeToString(sum[:])
}
func retentionChain(previous,receipt string)string{
 return retentionHash([]byte("FI-USN-retired-receipts/1:"+previous+":"+receipt))
}
func retentionFloorDigest(f retentionFloor)(string,error){
 f.SHA256=""
 raw,err:=json.Marshal(f)
 if err!=nil{return "",err}
 return retentionHash(raw),nil
}

// Load exact source receipt metadata without needing retired raw bytes.
func retentionSourceReceipt(dir string,before Cursor)(groupReceipt,error){
 var r groupReceipt
 if err:=readGroupJSON(groupReceiptPath(dir,before.NextUSN),&r);err!=nil{return r,err}
 if err:=validateGroupReceipt(r,before);err!=nil{return r,err}
 var intent groupIntent
 if err:=readGroupJSON(groupIntentPath(dir,before.NextUSN),&intent);err!=nil{return r,err}
 if !reflect.DeepEqual(intent,r.Intent){return r,ErrCorrupt}
 return r,nil
}

func (s *Store) validateRetentionFloor(f retentionFloor,checkHistory bool)error{
 return s.validateSourceFloor(f,checkHistory,false)
}

// Raw transfer has its own version and deliberately has no observation
// receipt. Only the explicitly archive-aware source path may adopt it.
func (s *Store) validateSourceFloor(f retentionFloor,checkHistory,archive bool)error{
 version:=retentionFloorVersion
 if archive{version=rawArchiveSourceFloorVersion}
 if f.Version!=version||!sameIdentity(f.Original,s.capture)||!sameIdentity(f.Before,s.capture)||!sameIdentity(f.After,s.capture)||
  !cursorAtOrBefore(f.Original.NextUSN,f.Before.NextUSN)||!cursorAtOrBefore(f.Before.NextUSN,f.After.NextUSN)||f.Before.NextUSN==f.After.NextUSN||
  !cursorAtOrBefore(f.After.NextUSN,s.processed.NextUSN)||!cursorAtOrBefore(s.processed.NextUSN,s.capture.NextUSN)||
  !validCaptureSHA256(f.SourceReceiptSHA256)||
  (archive&&f.ObservationReceiptSHA256!="")||(!archive&&!validCaptureSHA256(f.ObservationReceiptSHA256))||!validCaptureSHA256(f.SourceChainSHA256)||
  len(f.Files)==0||len(f.Files)>MaxPublicationGroupSegments{return ErrCorrupt}
 for _,c:=range []Cursor{f.Original,f.Before,f.After}{if err:=validateCursor(c);err!=nil{return err}}
 digest,err:=retentionFloorDigest(f)
 if err!=nil||digest!=f.SHA256{return fmt.Errorf("%w: retention floor digest differs",ErrCorrupt)}
 anchor,err:=loadCustodyAnchor(s.dir)
 if err==nil{
  if anchor.Source!=f.Original||anchor.NativeWitnessSHA256!=f.NativeWitnessSHA256||!json.Valid(f.NativeState)||
   len(f.NativeState)>4<<20||retentionHash(f.NativeState)!=f.NativeStateSHA256{return fmt.Errorf("%w: native retention snapshot differs",ErrCorrupt)}
 }else if !errors.Is(err,os.ErrNotExist){return err
 }else if f.NativeWitnessSHA256!=""||f.NativeStateSHA256!=""||len(f.NativeState)!=0{return ErrCorrupt}
 r,err:=retentionSourceReceipt(s.dir,f.Before)
 if err!=nil{return err}
 if r.SHA256!=f.SourceReceiptSHA256||len(r.Intent.Intervals)!=len(f.Files)||
  r.Intent.Intervals[len(r.Intent.Intervals)-1].Next!=f.After.NextUSN{return ErrCorrupt}
 for i,id:=range r.Intent.Intervals{
  file:=f.Files[i]
  if file.Name!=segmentNameMust(id.Start)||file.Bytes==0||file.Bytes>uint64(maxEnvelopeBytes)||!validCaptureSHA256(file.SHA256){return ErrCorrupt}
 }
 if checkHistory{
  // Startup-only: prove the entire contiguous retired receipt chain.
  // Do not accept a floor which skips a missing historical source group.
  pos:=f.Original
  chain:=""
  for pos.NextUSN!=f.After.NextUSN{
   prior,err:=retentionSourceReceipt(s.dir,pos)
   if err!=nil{return err}
   next:=prior.Intent.Intervals[len(prior.Intent.Intervals)-1].Next
   if !cursorAtOrBefore(next,f.After.NextUSN){return ErrCorrupt}
   chain=retentionChain(chain,prior.SHA256)
   pos.NextUSN=next
  }
  if chain!=f.SourceChainSHA256{return fmt.Errorf("%w: retired receipt chain differs",ErrCorrupt)}
 }
 return nil
}

func readRetentionFileIdentity(dir,name string)(retainedFileIdentity,error){
 path:=filepath.Join(dir,name)
 info,err:=os.Lstat(path)
 if err!=nil{return retainedFileIdentity{},err}
 if !info.Mode().IsRegular()||info.Size()<=0||info.Size()>maxEnvelopeBytes{return retainedFileIdentity{},ErrCorrupt}
 raw,err:=readNativeProofFile(path,maxEnvelopeBytes)
 if err!=nil{return retainedFileIdentity{},err}
 if int64(len(raw))!=info.Size(){return retainedFileIdentity{},ErrCorrupt}
 return retainedFileIdentity{Name:name,SHA256:retentionHash(raw),Bytes:uint64(len(raw))},nil
}

// Delete only files whose exact immutable envelopes were recorded before
// the floor was committed. Missing files are legal on interrupted replay.
func (s *Store) cleanupRetentionFloor(f retentionFloor,live bool)(uint64,error){
 var reclaimed uint64
 for _,file:=range f.Files{
  actual,err:=readRetentionFileIdentity(s.dir,file.Name)
  if errors.Is(err,os.ErrNotExist){continue}
  if err!=nil{return reclaimed,err}
  if actual!=file{return reclaimed,fmt.Errorf("%w: retired source envelope changed",ErrCorrupt)}
  if live{s.mu.Lock()}
  if live&&(s.capacityFailed||s.bytesUsed<file.Bytes){s.mu.Unlock();return reclaimed,ErrCorrupt}
  path:=filepath.Join(s.dir,file.Name)
  err=os.Remove(path)
  if err==nil{
   reclaimed+=file.Bytes
   if live{
    s.bytesUsed-=file.Bytes
    if s.capacity!=nil{
     if _,e:=os.Lstat(path);!errors.Is(e,os.ErrNotExist){err=errors.Join(e,ErrCorrupt)}else{err=s.capacity.Credit(file.Bytes)}
     if err!=nil{s.capacityFailed=true;err=s.capacity.Fail(err)}
    }
   }
  }
  if live{s.mu.Unlock()}
  if err!=nil{return reclaimed,err}
 }
 return reclaimed,nil
}

func (s *Store) openRetentionFloor()error{
 var f retentionFloor
 err:=readGroupJSON(filepath.Join(s.dir,retentionFloorName),&f)
 if errors.Is(err,os.ErrNotExist){return nil}
 if err!=nil{return err}
 if err:=s.validateRetentionFloor(f,true);err!=nil{return err}
 if s.boundedOriginal!=nil{
  // An authority startup inventory has already charged any surviving
  // retired files. Do not remove them locally before verified broker
  // reclamation can return those bytes.
  for _,file:=range f.Files{
   if _,err:=os.Lstat(filepath.Join(s.dir,file.Name));!errors.Is(err,os.ErrNotExist){return errors.Join(err,ErrRetentionNotAuthorized)}
  }
 }else if _,err:=s.cleanupRetentionFloor(f,false);err!=nil{return err}
 names,err:=s.listLocked()
 if err!=nil{return err}
 expected:=f.After.NextUSN
 for _,name:=range names{
  if name!=segmentNameMust(expected){return fmt.Errorf("%w: expected retained interval %s, found %s",ErrGap,expected,name)}
  seg,err:=loadSegmentAt(s.dir,name,s.capture)
  if err!=nil{return err}
  if seg.Batch.StartUSN!=expected{return ErrGap}
  expected=seg.Batch.NextUSN
 }
 if !cursorAtOrBefore(s.capture.NextUSN,expected){return fmt.Errorf("%w: retained source ends before capture cursor",ErrGap)}
 s.retention=&f
 return nil
}

// ReclaimIndependentGroup is an explicit owner-only transaction, not
// enabled in the installed runtime. The caller must bind original to the
// verified bootstrap identity, provide native admission and authenticated
// custody coverage, and have exclusive retention ownership. Observation
// and source-processing checkpoints must already be committed; no capture
// lock is held across sender requests or envelope hashing.
func (s *Store) ReclaimIndependentGroup(ctx context.Context,observationState string,original Cursor,coverage RetentionCoverage)(uint64,bool,error){
 if s==nil||ctx==nil||coverage==nil||s.boundedOriginal!=nil{return 0,false,ErrRetentionNotAuthorized}
 s.retentionMu.Lock()
 defer s.retentionMu.Unlock()
 if err:=validateCursor(original);err!=nil{return 0,false,err}
 s.mu.Lock()
 capture:=s.capture
 prior:=s.retention
 blocked:=s.capacityFailed||(s.capacity!=nil&&!s.capacity.RetentionReady())
 s.mu.Unlock()
 if blocked{return 0,false,ErrCorrupt}
 if !sameIdentity(original,capture){return 0,false,ErrConflict}
 var onDisk retentionFloor
 diskErr:=readGroupJSON(filepath.Join(s.dir,retentionFloorName),&onDisk)
 if prior==nil{
  if !errors.Is(diskErr,os.ErrNotExist){return 0,false,errors.New("FI retention floor requires exclusive startup reconciliation")}
 }else if diskErr!=nil||!reflect.DeepEqual(*prior,onDisk){
  return 0,false,errors.New("FI retention floor requires exclusive startup reconciliation")
 }
 before:=original
 chain:=""
 var reclaimed uint64
 if prior!=nil{
  if prior.Original!=original{return 0,false,ErrConflict}
  n,err:=s.cleanupRetentionFloor(*prior,true)
  reclaimed+=n
  if err!=nil{return reclaimed,false,err}
  before=prior.After
  chain=prior.SourceChainSHA256
 }
 candidate,ok,err:=CheckIndependentRetentionGroup(ctx,s.dir,observationState,before,coverage)
 if err!=nil||!ok{return reclaimed,false,err}
 f,err:=s.buildRetentionFloor(ctx,original,before,capture,prior,chain,candidate)
 if err!=nil{return reclaimed,false,err}
 s.mu.Lock()
 // Commit floor before removing anything. An ambiguous write error
 // leaves the old in-memory authority blocked until startup recovery.
 if err:=s.validateRetentionFloor(f,false);err!=nil{s.mu.Unlock();return reclaimed,false,err}
 raw,err:=json.Marshal(f)
 if err==nil&&len(raw)>maxGroupCheckpointBytes{err=ErrCapacity}
 if err!=nil{s.mu.Unlock();return reclaimed,false,err}
 path:=filepath.Join(s.dir,retentionFloorName)
 var finish func()error
 if s.capacityFailed{s.mu.Unlock();return reclaimed,false,ErrCorrupt}
 if s.capacity!=nil{
  var old uint64
  if prior!=nil{
   info,e:=os.Lstat(path)
   if e!=nil||!info.Mode().IsRegular()||info.Size()<=0{
    s.capacityFailed=true;err=s.capacity.Fail(errors.Join(e,ErrCorrupt));s.mu.Unlock();return reclaimed,false,err
   }
   old=uint64(info.Size())
  }
  finish,err=s.capacity.BeginReplacement(old,uint64(len(raw)))
  if err!=nil{s.mu.Unlock();return reclaimed,false,err}
 }
 fail:=func(err error)error{
  if s.capacity!=nil{s.capacityFailed=true;return s.capacity.Fail(err)}
  return err
 }
 if err:=atomicWrite(path,raw);err!=nil{err=fail(err);s.mu.Unlock();return reclaimed,false,err}
 if finish!=nil{if err:=finish();err!=nil{err=fail(err);s.mu.Unlock();return reclaimed,false,err}}
 s.retention=&f
 s.mu.Unlock()
 n,err:=s.cleanupRetentionFloor(f,true)
 return reclaimed+n,true,err
}

// buildRetentionFloor is read-only. The caller binds a verified custody
// candidate and serializes retirement of this source. No cursor or file
// may be advanced or removed here.
func(s *Store)buildRetentionFloor(ctx context.Context,original,before,capture Cursor,prior *retentionFloor,chain string,candidate RetentionGroup)(retentionFloor,error){
 r,err:=retentionSourceReceipt(s.dir,before)
 if err!=nil{return retentionFloor{},err}
 if r.SHA256!=candidate.SourceReceiptSHA256{return retentionFloor{},ErrCorrupt}
 f:=retentionFloor{Version:retentionFloorVersion,Original:original,Before:before,After:candidate.After,
  SourceReceiptSHA256:r.SHA256,ObservationReceiptSHA256:candidate.ObservationReceiptSHA256,
  SourceChainSHA256:retentionChain(chain,r.SHA256)}
 anchor,err:=loadCustodyAnchor(s.dir)
 if err==nil{
  if anchor.Source!=original{return retentionFloor{},ErrConflict}
  f.NativeWitnessSHA256=anchor.NativeWitnessSHA256
  f.NativeState=anchor.InitialState
  f.NativeStateSHA256=anchor.InitialStateSHA256
  if prior!=nil{f.NativeState=prior.NativeState;f.NativeStateSHA256=prior.NativeStateSHA256}
 }else if !errors.Is(err,os.ErrNotExist){return retentionFloor{},err}
 roots:=nativeRootInventory{}
 if f.NativeWitnessSHA256!=""{
  roots,err=s.readOriginalRootInventory(anchor.InitialState)
  if err!=nil{return retentionFloor{},err}
  floorRoots,err:=s.readOriginalRootInventory(f.NativeState)
  if err!=nil||floorRoots!=roots{return retentionFloor{},errors.Join(err,ErrCorrupt)}
 }
 var size uint64
 for _,id:=range r.Intent.Intervals{
  if err:=ctx.Err();err!=nil{return retentionFloor{},err}
  name:=segmentNameMust(id.Start)
  seg,err:=loadSegmentAt(s.dir,name,capture)
  if err!=nil{return retentionFloor{},err}
  if publicationIdentity(seg)!=id{return retentionFloor{},ErrCorrupt}
  if f.NativeWitnessSHA256!=""{
   if seg.Exclusion==nil||!json.Valid(seg.CustodyState)||seg.CustodyPreviousStateSHA256!=f.NativeStateSHA256{return retentionFloor{},ErrCorrupt}
   if records.VerifiedCustodyExclusionPolicy(seg.Exclusion.Policy)&&seg.Exclusion.NativeWitnessSHA256!=f.NativeWitnessSHA256{return retentionFloor{},ErrCorrupt}
   if err:=verifyNativeRootTransition(roots,seg.CustodyState,*seg.Exclusion,f.NativeWitnessSHA256);err!=nil{return retentionFloor{},err}
   f.NativeState=seg.CustodyState
   f.NativeStateSHA256=retentionHash(f.NativeState)
  }else if seg.Exclusion!=nil||len(seg.CustodyState)!=0{return retentionFloor{},ErrCorrupt}
  file,err:=readRetentionFileIdentity(s.dir,name)
  if err!=nil{return retentionFloor{},err}
  if file.Bytes>^uint64(0)-size{return retentionFloor{},ErrCorrupt}
  size+=file.Bytes
  f.Files=append(f.Files,file)
 }
 if size!=candidate.RawBytes{return retentionFloor{},ErrCorrupt}
 f.SHA256,err=retentionFloorDigest(f)
 if err!=nil{return retentionFloor{},err}
 if err:=ctx.Err();err!=nil{return retentionFloor{},err}
 return f,nil
}
