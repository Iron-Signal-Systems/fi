// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package usncapture

import(
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "os"
 "path/filepath"
 "reflect"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
)

// BoundedRetirementRecord is a single atomic authority-owned retirement
// witness. It binds original raw bytes, exact sender custody, native
// classifier state, and the compact history successor. It must reside
// in an authority-only write namespace, NOT a producer-owned directory.
// Merely constructing or reading this record grants no deletion right.
type BoundedRetirementRecord struct{
 Version string
 PriorSHA256 string
 Floor retentionFloor
 History DirectoryHistoryFloor
 Custody IndependentRetentionProof
 HistoryFiles []retainedFileIdentity
 SHA256 string
}
const maxBoundedRetirementBytes=12<<20

// RetirementFile is an immutable logical identity. The Windows authority
// must separately pin the actual native file/volume and reject aliases;
// byte counts supplied by producers are never an accounting credit.
type RetirementFile struct{
 Name,SHA256 string
 Bytes uint64
}
func(r BoundedRetirementRecord)Files()[]RetirementFile{
 out:=make([]RetirementFile,0,len(r.Floor.Files)+len(r.HistoryFiles))
 for _,set:=range [][]retainedFileIdentity{r.Floor.Files,r.HistoryFiles}{
  for _,f:=range set{out=append(out,RetirementFile(f))}
 }
 return out
}
func(r BoundedRetirementRecord)Before()Cursor{return r.Floor.Before}
func(r BoundedRetirementRecord)After()Cursor{return r.Floor.After}
func(r BoundedRetirementRecord)Encoded()([]byte,error){
 digest,err:=boundedRetirementDigest(r)
 if err!=nil||digest!=r.SHA256{return nil,errors.Join(err,ErrCorrupt)}
 raw,err:=json.Marshal(r)
 if err!=nil||len(raw)>maxBoundedRetirementBytes{return nil,errors.Join(err,ErrCapacity)}
 return raw,nil
}
func boundedRetirementDigest(r BoundedRetirementRecord)(string,error){
 r.SHA256=""
 raw,err:=json.Marshal(r)
 if err!=nil{return "",err}
 if len(raw)>maxBoundedRetirementBytes-128{return "",ErrCapacity}
 return retentionHash(raw),nil
}
func boundedRetirementStore(source string)(*Store,error){
 seed,err:=ReadBoundedSourceSeed(source)
 if err!=nil{return nil,err}
 if filepath.Base(source)!=seed.Source.ScopeID{return nil,ErrConflict}
 // Read processed first; capture may move forward concurrently.
 processed,err:=readCursor(filepath.Join(source,processedName))
 if err!=nil{return nil,err}
 capture,err:=readCursor(filepath.Join(source,captureName))
 if err!=nil{return nil,err}
 s:=&Store{dir:source,processed:processed,capture:capture,boundedOriginal:&seed}
 if err:=s.verifyBoundedOriginal();err!=nil{return nil,err}
 return s,nil
}
func validateBoundedRetirement(s *Store,r BoundedRetirementRecord,history bool)error{
 if s==nil||s.boundedOriginal==nil||r.Version!="fi-bounded-retirement/1"{return ErrRetentionNotAuthorized}
 if (r.Floor.Before==r.Floor.Original)!=(r.PriorSHA256=="")||r.PriorSHA256!=""&&!validCaptureSHA256(r.PriorSHA256){return ErrCorrupt}
 if err:=s.validateRetentionFloor(r.Floor,history);err!=nil{return err}
 if r.Floor.Original!=s.boundedOriginal.Source||r.Floor.NativeWitnessSHA256!=s.boundedOriginal.WitnessSHA256{return ErrConflict}
 if err:=ValidateDirectoryHistoryFloor(r.History);err!=nil{return err}
 if r.History.Original!=r.Floor.Original||r.History.After!=r.Floor.After||r.History.SourceChainSHA256!=r.Floor.SourceChainSHA256{return ErrCorrupt}
 p:=r.Custody
 g:=p.Group
 if p.Version!="fi-usn-independent-retention-proof/1"||!validCaptureSHA256(p.SourceCustodySHA256)||g.SourceMembers<1||g.ObservationMembers<0||
  (g.ObservationMembers>0)!=validCaptureSHA256(p.ObservationCustodySHA256)||(g.ObservationMembers==0&&p.ObservationCustodySHA256!="")||
  g.Before!=r.Floor.Before||g.After!=r.Floor.After||g.SourceReceiptSHA256!=r.Floor.SourceReceiptSHA256||g.ObservationReceiptSHA256!=r.Floor.ObservationReceiptSHA256||g.SegmentCount!=len(r.Floor.Files)||len(r.HistoryFiles)!=len(r.Floor.Files){return ErrCorrupt}
 p.SHA256=""
 raw,err:=json.Marshal(p)
 if err!=nil||retentionHash(raw)!=r.Custody.SHA256{return errors.Join(err,ErrCorrupt)}
 var size uint64
 for i,f:=range r.Floor.Files{
  h:=r.HistoryFiles[i]
  if h.Name!=historyFilePrefix+f.Name||h.Bytes==0||h.Bytes>uint64(maxEnvelopeBytes)||!validCaptureSHA256(h.SHA256)||f.Bytes>^uint64(0)-size{return ErrCorrupt}
  size+=f.Bytes
 }
 if size!=g.RawBytes{return ErrCorrupt}
 digest,err:=boundedRetirementDigest(r)
 if err!=nil||digest!=r.SHA256{return errors.Join(err,ErrCorrupt)}
 return nil
}
// ReadBoundedRetirementRecord reads an independently native-admitted
// authority file. The caller must verify the protected authority ACL and
// physical source association before using this result for restart/cleanup.
func ReadBoundedRetirementRecord(source,authorityFile string)(BoundedRetirementRecord,error){
 var zero BoundedRetirementRecord
 if !filepath.IsAbs(source)||!filepath.IsAbs(authorityFile)||pathsOverlap(source,filepath.Dir(authorityFile)){return zero,ErrConflict}
 raw,err:=readNativeProofFile(authorityFile,maxBoundedRetirementBytes)
 if err!=nil{return zero,err}
 var r BoundedRetirementRecord
 if err:=strictGroupJSON(raw,&r);err!=nil{return zero,err}
 canonical,err:=json.Marshal(r)
 if err!=nil||!bytes.Equal(raw,canonical){return zero,errors.Join(err,ErrCorrupt)}
 s,err:=boundedRetirementStore(source)
 if err!=nil{return zero,err}
 if err:=validateBoundedRetirement(s,r,true);err!=nil{return zero,err}
 return r,nil
}
func pathsOverlap(a,b string)bool{
 for _,p:=range [][2]string{{a,b},{b,a}}{
  rel,err:=filepath.Rel(p[0],p[1])
  if err==nil&&(rel=="."||filepath.IsLocal(rel)){return true}
 }
 return false
}

// RemainingBoundedRetirementFiles validates every surviving raw/history
// object against the committed witness. Missing files are normal only
// after authority publication. A changed object is never credited.
func RemainingBoundedRetirementFiles(source string,r BoundedRetirementRecord)([]RetirementFile,error){
 s,err:=boundedRetirementStore(source)
 if err!=nil{return nil,err}
 if err:=validateBoundedRetirement(s,r,false);err!=nil{return nil,err}
 var out []RetirementFile
 for _,f:=range r.Files(){
  if filepath.Base(f.Name)!=f.Name||strings.ContainsAny(f.Name,":/\\"){return nil,ErrCorrupt}
  got,err:=readRetentionFileIdentity(source,f.Name)
  if errors.Is(err,os.ErrNotExist){continue}
  if err!=nil||RetirementFile(got)!=f{return nil,errors.Join(err,ErrCorrupt)}
  out=append(out,f)
 }
 return out,nil
}

// PrepareBoundedRetirement is called by trusted authority code with the
// native source/state paths, exact previous authority record (if any),
// and the authenticated sender custody verifier. It performs no writes.
// A new floor cannot skip unfinished deletion from the previous one.
func PrepareBoundedRetirement(ctx context.Context,source,state string,prior *BoundedRetirementRecord,verify RetentionCustodyVerifier)(BoundedRetirementRecord,bool,error){
 var zero BoundedRetirementRecord
 if ctx==nil||verify==nil{return zero,false,ErrRetentionNotAuthorized}
 s,err:=boundedRetirementStore(source)
 if err!=nil{return zero,false,err}
 original:=s.boundedOriginal.Source
 if (len(s.boundedOriginal.MonitoredRoots)>1)!=(state!=""){return zero,false,ErrRetentionNotAuthorized}
 if state!=""{
  if err:=VerifyBoundedObservationSeed(state,*s.boundedOriginal);err!=nil{return zero,false,err}
 }
 before,chain:=original,""
 var previous *retentionFloor
 var previousHistory *DirectoryHistoryFloor
 priorSHA:=""
 if prior!=nil{
  if err:=validateBoundedRetirement(s,*prior,true);err!=nil{return zero,false,err}
  remaining,err:=RemainingBoundedRetirementFiles(source,*prior)
  if err!=nil||len(remaining)!=0{return zero,false,errors.Join(err,ErrRetentionNotAuthorized)}
  before,chain=prior.Floor.After,prior.Floor.SourceChainSHA256
  previous,previousHistory=&prior.Floor,&prior.History
  priorSHA=prior.SHA256
 }
 proof,ok,err:=VerifyIndependentRetentionCustody(ctx,source,state,before,verify)
 if err!=nil||!ok{return zero,false,err}
 floor,err:=s.buildRetentionFloor(ctx,original,before,s.capture,previous,chain,proof.Group)
 if err!=nil{return zero,false,err}
 h,err:=PrepareDirectoryHistoryFloor(source,original,before,previousHistory)
 if err!=nil{return zero,false,err}
 r:=BoundedRetirementRecord{Version:"fi-bounded-retirement/1",PriorSHA256:priorSHA,Floor:floor,History:h,Custody:proof}
 for _,raw:=range floor.Files{
  f,err:=readRetentionFileIdentity(source,historyFilePrefix+raw.Name)
  if err!=nil{return zero,false,err}
  r.HistoryFiles=append(r.HistoryFiles,f)
 }
 r.SHA256,err=boundedRetirementDigest(r)
 if err!=nil{return zero,false,err}
 if err:=validateBoundedRetirement(s,r,false);err!=nil{return zero,false,err}
 remaining,err:=RemainingBoundedRetirementFiles(source,r)
 if err!=nil||!reflect.DeepEqual(remaining,r.Files()){return zero,false,errors.Join(err,ErrCorrupt)}
 if err:=ctx.Err();err!=nil{return zero,false,err}
 return r,true,nil
}


// adoptStartupRetirement is deliberately startup-only. The authority must
// have completed exact native removal before the producer can reopen.
// It changes no durable file and does not claim capacity credits.
func(s *Store)adoptStartupRetirement(r BoundedRetirementRecord)error{
 if err:=validateBoundedRetirement(s,r,true);err!=nil{return err}
 if _,err:=os.Lstat(filepath.Join(s.dir,retentionFloorName));!errors.Is(err,os.ErrNotExist){return errors.Join(err,ErrRetentionNotAuthorized)}
 remaining,err:=RemainingBoundedRetirementFiles(s.dir,r)
 if err!=nil||len(remaining)!=0{return errors.Join(err,ErrRetentionNotAuthorized)}
 names,err:=s.listLocked()
 if err!=nil{return err}
 expected:=r.After().NextUSN
 for _,name:=range names{
  seg,err:=loadSegmentAt(s.dir,name,s.capture)
  if err!=nil{return err}
  if seg.Batch.StartUSN!=expected{return ErrGap}
  expected=seg.Batch.NextUSN
 }
 if !cursorAtOrBefore(s.capture.NextUSN,expected){return ErrGap}
 s.retention=&r.Floor
 return nil
}

// OpenBoundedDirectoryHistoryAtRetirement restores the exact compact
// authority floor and independently verifies the remaining raw/history
// suffix. Runtime callers must authenticate the native record beforehand.
// readOnly selects the governed reader rather than the USN history writer.
func OpenBoundedDirectoryHistoryAtRetirement(source string,seed BoundedSourceSeed,a capturecapacity.Authority,readOnly bool,retired *BoundedRetirementRecord)(*DirectoryHistoryIndex,error){
 if !a.Valid(){return nil,capturecapacity.ErrAuthority}
 if err:=ValidateBoundedSourceSeed(seed);err!=nil{return nil,err}
 if retired==nil{
  if readOnly{return OpenReadOnlyDirectoryHistoryIndex(source,seed.Source)}
  return OpenAccountedDirectoryHistoryIndex(source,seed.Source,a)
 }
 s,err:=boundedRetirementStore(source)
 if err!=nil{return nil,err}
 if s.boundedOriginal.WitnessSHA256!=seed.WitnessSHA256{return nil,ErrConflict}
 if err:=validateBoundedRetirement(s,*retired,true);err!=nil{return nil,err}
 remaining,err:=RemainingBoundedRetirementFiles(source,*retired)
 if err!=nil||len(remaining)!=0{return nil,errors.Join(err,ErrRetentionNotAuthorized)}
 h,err:=openDirectoryHistoryAtFloor(source,seed.Source,retired.History)
 if err!=nil{return nil,err}
 h.readOnly=readOnly
 if !readOnly{h.capacity=&a}
 return h,nil
}


// A governed checkpoint must already cover every retired original source
// interval. A floor is never authority to advance or recreate that cursor.
func VerifyObservationRetirementBoundary(cursor Cursor,r BoundedRetirementRecord)error{
 if err:=validateCursor(cursor);err!=nil{return err}
 if !sameIdentity(cursor,r.After())||!cursorAtOrBefore(r.After().NextUSN,cursor.NextUSN){return ErrConflict}
 return nil
}
