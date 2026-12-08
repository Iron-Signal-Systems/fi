// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "os"
 "path/filepath"
 "reflect"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
)

const rawArchiveSourceFloorVersion="fi-usn-raw-archive-source-floor/1"

// RawArchiveFloor is a separate, cumulative source working-storage
// boundary. It binds the protected replacement receipt and source
// custody but intentionally contains no governed observation receipt.
// Neither this type nor its digest grants physical deletion rights.
// The native authority must authenticate the replacement and commit
// this exact record before any original working bytes are removed.
type RawArchiveFloor struct{
 Version string
 PriorSHA256 string
 ReclaimedRawPrefixBytes uint64
 ProtectedReceiptSHA256 string
 Floor retentionFloor
 History DirectoryHistoryFloor
 Proof RawArchiveTransferProof
 SHA256 string
}
func(r RawArchiveFloor)Before()Cursor{return r.Floor.Before}
func(r RawArchiveFloor)After()Cursor{return r.Floor.After}
func(r RawArchiveFloor)Files()[]RetirementFile{return append([]RetirementFile(nil),r.Proof.Files...)}
func rawArchiveFloorDigest(r RawArchiveFloor)(string,error){
 r.SHA256=""
 raw,err:=json.Marshal(r)
 if err!=nil||len(raw)>maxBoundedRetirementBytes-128{return "",errors.Join(err,ErrCapacity)}
 return retentionHash(raw),nil
}
func(r RawArchiveFloor)Encoded()([]byte,error){
 digest,err:=rawArchiveFloorDigest(r)
 if err!=nil||digest!=r.SHA256{return nil,errors.Join(err,ErrCorrupt)}
 return json.Marshal(r)
}
func validateRawArchiveFloor(s *Store,r RawArchiveFloor,history bool)error{
 if s==nil||s.boundedOriginal==nil||r.Version!="fi-usn-raw-archive-floor/1"||!validCaptureSHA256(r.ProtectedReceiptSHA256){return ErrRetentionNotAuthorized}
 if (r.Before()==s.boundedOriginal.Source)!=(r.PriorSHA256=="")||r.PriorSHA256!=""&&!validCaptureSHA256(r.PriorSHA256){return ErrCorrupt}
 if err:=s.validateSourceFloor(r.Floor,history,true);err!=nil{return err}
 if r.Floor.Original!=s.boundedOriginal.Source||r.Floor.NativeWitnessSHA256!=s.boundedOriginal.WitnessSHA256{return ErrConflict}
 if err:=ValidateDirectoryHistoryFloor(r.History);err!=nil{return err}
 if r.History.Original!=r.Floor.Original||r.History.After!=r.After()||r.History.SourceChainSHA256!=r.Floor.SourceChainSHA256{return ErrCorrupt}
 p:=r.Proof
 w:=p.Archive
 if p.Version!="fi-usn-raw-archive-transfer/1"||w.Version!="fi-usn-observation-archive/1"||
  w.Before!=r.Before()||w.After!=r.After()||w.SourceReceiptSHA256!=r.Floor.SourceReceiptSHA256||
  w.Bytes==0||w.Bytes>512<<20||!validCaptureSHA256(w.SHA256)||!validCaptureSHA256(p.SourceCustodySHA256)||
  len(p.Files)!=2*len(r.Floor.Files){return ErrCorrupt}
 p.SHA256=""
 raw,err:=json.Marshal(p)
 if err!=nil||retentionHash(raw)!=r.Proof.SHA256{return errors.Join(err,ErrCorrupt)}
 var size uint64
 for i,f:=range r.Floor.Files{
  h:=p.Files[2*i+1]
  if p.Files[2*i]!=RetirementFile(f)||h.Name!=historyFilePrefix+f.Name||h.Bytes==0||h.Bytes>uint64(maxEnvelopeBytes)||!validCaptureSHA256(h.SHA256)||f.Bytes>^uint64(0)-size{return ErrCorrupt}
  size+=f.Bytes
 }
 if size!=p.RawBytes||r.ReclaimedRawPrefixBytes<size||r.PriorSHA256==""&&r.ReclaimedRawPrefixBytes!=size{return ErrCorrupt}
 digest,err:=rawArchiveFloorDigest(r)
 if err!=nil||digest!=r.SHA256{return errors.Join(err,ErrCorrupt)}
 return nil
}
func remainingRawArchiveFiles(source string,r RawArchiveFloor)([]RetirementFile,error){
 var out []RetirementFile
 for _,f:=range r.Files(){
  got,err:=readRetentionFileIdentity(source,f.Name)
  if errors.Is(err,os.ErrNotExist){continue}
  if err!=nil||RetirementFile(got)!=f{return nil,errors.Join(err,ErrCorrupt)}
  out=append(out,f)
 }
 return out,nil
}

// PrepareRawArchiveFloor consumes an exact independently verified transfer
// proof. The caller holds the native cleanup guard and the protected
// archive pin. An incomplete prior deletion cannot be skipped.
func PrepareRawArchiveFloor(ctx context.Context,source string,prior *RawArchiveFloor,p RawArchiveTransferProof,protectedReceiptSHA256 string)(RawArchiveFloor,error){
 var zero RawArchiveFloor
 if ctx==nil||!validCaptureSHA256(protectedReceiptSHA256){return zero,ErrRetentionNotAuthorized}
 s,err:=boundedRetirementStore(source)
 if err!=nil{return zero,err}
 original:=s.boundedOriginal.Source
 before,chain:=original,""
 var previous *retentionFloor
 var previousHistory *DirectoryHistoryFloor
 var priorSHA string
 var priorBytes uint64
 if prior!=nil{
  if err:=validateRawArchiveFloor(s,*prior,false);err!=nil{return zero,err}
  remaining,err:=remainingRawArchiveFiles(source,*prior)
  if err!=nil||len(remaining)!=0{return zero,errors.Join(err,ErrRetentionNotAuthorized)}
  before,chain=prior.After(),prior.Floor.SourceChainSHA256
  previous,previousHistory=&prior.Floor,&prior.History
  priorSHA,priorBytes=prior.SHA256,prior.ReclaimedRawPrefixBytes
 }
 if p.Archive.Before!=before||p.RawBytes==0||p.RawBytes>^uint64(0)-priorBytes{return zero,ErrConflict}
 f,err:=s.buildRetentionFloor(ctx,original,before,s.capture,previous,chain,RetentionGroup{
  Before:before,After:p.Archive.After,SourceReceiptSHA256:p.Archive.SourceReceiptSHA256,RawBytes:p.RawBytes,
 })
 if err!=nil{return zero,err}
 f.Version=rawArchiveSourceFloorVersion
 f.SHA256,err=retentionFloorDigest(f)
 if err!=nil{return zero,err}
 h,err:=PrepareDirectoryHistoryFloor(source,original,before,previousHistory)
 if err!=nil{return zero,err}
 r:=RawArchiveFloor{Version:"fi-usn-raw-archive-floor/1",PriorSHA256:priorSHA,ReclaimedRawPrefixBytes:priorBytes+p.RawBytes,ProtectedReceiptSHA256:protectedReceiptSHA256,Floor:f,History:h,Proof:p}
 r.SHA256,err=rawArchiveFloorDigest(r)
 if err!=nil{return zero,err}
 if err:=validateRawArchiveFloor(s,r,false);err!=nil{return zero,err}
 remaining,err:=remainingRawArchiveFiles(source,r)
 if err!=nil||!reflect.DeepEqual(remaining,r.Files()){return zero,errors.Join(err,ErrCorrupt)}
 if err:=ctx.Err();err!=nil{return zero,err}
 return r,nil
}

// ReadRawArchiveFloor checks the canonical source boundary even after
// original raw files have been reclaimed. Native receipt and archive
// validation remain a separate authority obligation.
func ReadRawArchiveFloor(source,path string,history bool)(RawArchiveFloor,error){
 var zero RawArchiveFloor
 if !filepath.IsAbs(source)||!filepath.IsAbs(path)||pathsOverlap(source,filepath.Dir(path)){return zero,ErrConflict}
 raw,err:=readNativeProofFile(path,maxBoundedRetirementBytes)
 if err!=nil{return zero,err}
 var r RawArchiveFloor
 if err:=strictGroupJSON(raw,&r);err!=nil{return zero,err}
 canonical,err:=json.Marshal(r)
 if err!=nil||!bytes.Equal(raw,canonical){return zero,errors.Join(err,ErrCorrupt)}
 s,err:=boundedRetirementStore(source)
 if err!=nil{return zero,err}
 if err:=validateRawArchiveFloor(s,r,history);err!=nil{return zero,err}
 return r,nil
}
func RemainingRawArchiveFiles(source string,r RawArchiveFloor)([]RetirementFile,error){
 s,err:=boundedRetirementStore(source)
 if err!=nil{return nil,err}
 if err:=validateRawArchiveFloor(s,r,false);err!=nil{return nil,err}
 return remainingRawArchiveFiles(source,r)
}


// OpenBoundedAccountedAtRawArchive resumes only the source owner's
// working queue. The observation owner must keep its independent
// cursor and archive-aware history; this floor must not be used there.
func OpenBoundedAccountedAtRawArchive(dir string,seed BoundedSourceSeed,maxPendingBytes uint64,a capturecapacity.Authority,r *RawArchiveFloor)(*Store,error){
 if r==nil{return OpenBoundedAccounted(dir,seed,maxPendingBytes,a)}
 if !a.Valid(){return nil,capturecapacity.ErrAuthority}
 if err:=ValidateBoundedSourceSeed(seed);err!=nil{return nil,err}
 actual,err:=ReadBoundedSourceSeed(dir)
 if err!=nil||actual.WitnessSHA256!=seed.WitnessSHA256{return nil,errors.Join(err,ErrConflict)}
 return openStoreWithSourceFloors(dir,maxPendingBytes,&a,nil,r)
}
func(s *Store)adoptStartupRawArchive(r RawArchiveFloor)error{
 if err:=validateRawArchiveFloor(s,r,true);err!=nil{return err}
 if _,err:=os.Lstat(filepath.Join(s.dir,retentionFloorName));!errors.Is(err,os.ErrNotExist){return errors.Join(err,ErrRetentionNotAuthorized)}
 remaining,err:=remainingRawArchiveFiles(s.dir,r)
 if err!=nil||len(remaining)!=0{return errors.Join(err,ErrRetentionNotAuthorized)}
 s.retention=&r.Floor
 s.authorityRawPrefixBytes=r.ReclaimedRawPrefixBytes
 s.authorityFloorSHA256=r.SHA256
 return nil
}
func OpenBoundedSourceHistoryAtRawArchive(source string,seed BoundedSourceSeed,a capturecapacity.Authority,r *RawArchiveFloor)(*DirectoryHistoryIndex,error){
 if r==nil{return OpenBoundedDirectoryHistoryAtRetirement(source,seed,a,false,nil)}
 if !a.Valid(){return nil,capturecapacity.ErrAuthority}
 if err:=ValidateBoundedSourceSeed(seed);err!=nil{return nil,err}
 s,err:=boundedRetirementStore(source)
 if err!=nil{return nil,err}
 if s.boundedOriginal.WitnessSHA256!=seed.WitnessSHA256{return nil,ErrConflict}
 if err:=validateRawArchiveFloor(s,*r,true);err!=nil{return nil,err}
 remaining,err:=remainingRawArchiveFiles(source,*r)
 if err!=nil||len(remaining)!=0{return nil,errors.Join(err,ErrRetentionNotAuthorized)}
 h,err:=openDirectoryHistoryAtFloor(source,seed.Source,r.History)
 if err!=nil{return nil,err}
 h.capacity=&a
 return h,nil
}
// AdoptCompletedRawArchiveCleanup returns the source's local logical
// queue allowance after native authority deletion and ledger credit.
// It never changes either durable source or observation cursor.
func(s *Store)AdoptCompletedRawArchiveCleanup(r RawArchiveFloor)error{
 if s==nil||s.boundedOriginal==nil{return ErrRetentionNotAuthorized}
 s.retentionMu.Lock()
 defer s.retentionMu.Unlock()
 view,err:=boundedRetirementStore(s.dir)
 if err!=nil{return err}
 if view.boundedOriginal.WitnessSHA256!=s.boundedOriginal.WitnessSHA256{return ErrConflict}
 if err:=validateRawArchiveFloor(view,r,false);err!=nil{return err}
 remaining,err:=remainingRawArchiveFiles(s.dir,r)
 if err!=nil||len(remaining)!=0{return errors.Join(err,ErrRetentionNotAuthorized)}
 s.mu.Lock()
 defer s.mu.Unlock()
 if s.capacityFailed{return capturecapacity.ErrAuthority}
 if !sameIdentity(s.processed,r.After())||!cursorAtOrBefore(r.After().NextUSN,s.processed.NextUSN){return ErrConflict}
 if s.authorityFloorSHA256==r.SHA256{return nil}
 if s.retention!=nil{
  if s.retention.Version!=rawArchiveSourceFloorVersion||!cursorAtOrBefore(s.retention.After.NextUSN,r.Before().NextUSN)||s.retention.After==r.After(){return ErrConflict}
  if s.retention.After==r.Before()&&r.PriorSHA256!=s.authorityFloorSHA256{return ErrConflict}
 }
 if r.ReclaimedRawPrefixBytes<=s.authorityRawPrefixBytes{return ErrCorrupt}
 delta:=r.ReclaimedRawPrefixBytes-s.authorityRawPrefixBytes
 if delta>s.bytesUsed{return ErrCorrupt}
 s.startupNativeSnapshot=nil
 s.startupNativeCursor=Cursor{}
 s.bytesUsed-=delta
 f:=r.Floor
 s.retention=&f
 s.authorityRawPrefixBytes=r.ReclaimedRawPrefixBytes
 s.authorityFloorSHA256=r.SHA256
 return nil
}
