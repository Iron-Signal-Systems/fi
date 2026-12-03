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

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

type RetentionEvidenceLane string
const (
 RetentionSourceLane RetentionEvidenceLane="usn"
 RetentionObservationLane RetentionEvidenceLane="governed-collector"
)

// RetentionCoverage must be provided by an authenticated custody authority.
// It checks exact released membership against durable sender-owned compressed
// custody or an exact durable receiver ACK. A false result is ordinary
// incomplete custody, not permission to discard evidence. The producer
// cannot manufacture this authority from its own checkpoint or spool.
type RetentionCoverage func(context.Context,RetentionEvidenceLane,[]spool.ReleasedBatch)(bool,error)

// RetentionGroup identifies a contiguous original-source group that has
// completed both independently committed producer checkpoints and custody
// checks. This is a point-in-time candidate, not a deletion authorization.
// The retention transaction must still establish the native ancestry floor,
// durably record its proof, and revalidate the original objects before removal.
type RetentionGroup struct{
 Before,After Cursor
 SourceReceiptSHA256,ObservationReceiptSHA256 string
 SegmentCount int
 SourceMembers,ObservationMembers int
 RawBytes uint64
}

// CheckIndependentRetentionGroup evaluates one exact committed source
// group. The observation processor consumes this same source group, so
// both receipts must agree on every interval, including source hashes.
// No raw or checkpoint writes occur. No capture mutex is held over disk
// reads or the sender custody request. The caller owns the retention lane
// and must exclude concurrent reclamation of the candidate; capture and
// processing may continue advancing monotonically.
func CheckIndependentRetentionGroup(ctx context.Context,source,state string,before Cursor,coverage RetentionCoverage)(RetentionGroup,bool,error){
 var zero RetentionGroup
 if ctx==nil||coverage==nil||!filepath.IsAbs(source)||(state!=""&&!filepath.IsAbs(state)){
  return zero,false,errors.New("FI independent retention requires exact roots and custody authority")
 }
 if err:=ctx.Err();err!=nil{return zero,false,err}
 if err:=validateCursor(before);err!=nil{return zero,false,err}
 if state==""{
  if _,err:=sourceOnlyRetentionSeed(source,before);err!=nil{return zero,false,err}
 }else{for _,pair:=range [][2]string{{source,state},{state,source}}{
  rel,err:=filepath.Rel(pair[0],pair[1])
  // Different drive letters are legitimate; native root admission is
  // a separate prerequisite. On the same volume reject nesting.
  if err==nil&&(rel=="."||filepath.IsLocal(rel)){
   return zero,false,errors.New("FI independent retention source and observation state overlap")
  }
 }}
 processed,err:=readCursor(filepath.Join(source,processedName))
 if err!=nil{return zero,false,err}
 if !sameIdentity(before,processed){return zero,false,ErrConflict}
 start,_:=strconv.ParseUint(before.NextUSN,10,64)
 high,_:=strconv.ParseUint(processed.NextUSN,10,64)
 if start>high{return zero,false,ErrConflict}
 if start==high{return zero,false,nil}
 var src groupReceipt
 if err:=readGroupJSON(groupReceiptPath(source,before.NextUSN),&src);err!=nil{return zero,false,err}
 if err:=validateGroupReceipt(src,before);err!=nil{return zero,false,err}
 var intent groupIntent
 if err:=readGroupJSON(groupIntentPath(source,before.NextUSN),&intent);err!=nil{return zero,false,err}
 if !reflect.DeepEqual(intent,src.Intent){return zero,false,ErrCorrupt}
 after:=before
 after.NextUSN=intent.Intervals[len(intent.Intervals)-1].Next
 end,_:=strconv.ParseUint(after.NextUSN,10,64)
 if end>high{return zero,false,fmt.Errorf("%w: retention group exceeds committed source",ErrCorrupt)}
 var observationDigest string
 var observationMembers []spool.ReleasedBatch
 if state==""{
  // Absence of a governed lane is an original configuration fact,
  // not a synthetic observation receipt or a missing checkpoint waiver.
  seed,err:=sourceOnlyRetentionSeed(source,before)
  if err!=nil{return zero,false,err}
  observationDigest,err=sourceOnlyRetentionDigest(seed,src)
  if err!=nil{return zero,false,err}
 }else{
 observation,err:=readCursor(filepath.Join(state,observationCursorName))
 if errors.Is(err,os.ErrNotExist){return zero,false,nil}
 if err!=nil{return zero,false,err}
 if !sameIdentity(before,observation){return zero,false,ErrConflict}
 observed,_:=strconv.ParseUint(observation.NextUSN,10,64)
 if observed>high{
  // Independent source processing can advance after the earlier snapshot.
  // Re-read its durable high-water mark rather than treating this normal
  // concurrency as source corruption.
  latest,err:=readCursor(filepath.Join(source,processedName))
  if err!=nil{return zero,false,err}
  if !sameIdentity(before,latest)||!cursorAtOrBefore(observation.NextUSN,latest.NextUSN){return zero,false,ErrConflict}
 }
 if observed<end{return zero,false,nil}
 name:=segmentNameMust(before.NextUSN)
 var obs independentObservationReceipt
 if err:=readGroupJSON(filepath.Join(state,"observation-receipt-"+name),&obs);err!=nil{return zero,false,err}
 if err:=validateIndependentObservationReceipt(obs,before);err!=nil{return zero,false,err}
 var obsIntent groupIntent
 if err:=readGroupJSON(filepath.Join(state,"observation-intent-"+name),&obsIntent);err!=nil{return zero,false,err}
 if !reflect.DeepEqual(obsIntent,intent)||!reflect.DeepEqual(obs.Intent,intent){
  return zero,false,fmt.Errorf("%w: governed retention interval differs from original source",ErrCorrupt)
 }
  observationDigest=obs.SHA256
  observationMembers=obs.Members
 }
 segments,err:=readExactGroupSegments(source,before,processed,intent)
 if err!=nil{return zero,false,err}
 var rawBytes uint64
 for _,seg:=range segments{
  if err:=ctx.Err();err!=nil{return zero,false,err}
  info,err:=os.Lstat(filepath.Join(source,seg.Name))
  if err!=nil{return zero,false,err}
  if !info.Mode().IsRegular()||info.Size()<=0||uint64(info.Size())>^uint64(0)-rawBytes{return zero,false,ErrCorrupt}
  rawBytes+=uint64(info.Size())
 }
 ok,err:=coverage(ctx,RetentionSourceLane,append([]spool.ReleasedBatch(nil),src.Members...))
 if err!=nil||!ok{return zero,false,err}
 if len(observationMembers)>0{
  ok,err=coverage(ctx,RetentionObservationLane,append([]spool.ReleasedBatch(nil),observationMembers...))
  if err!=nil||!ok{return zero,false,err}
 }
 if err:=ctx.Err();err!=nil{return zero,false,err}
 return RetentionGroup{Before:before,After:after,SourceReceiptSHA256:src.SHA256,
  ObservationReceiptSHA256:observationDigest,SegmentCount:len(segments),SourceMembers:len(src.Members),
  ObservationMembers:len(observationMembers),RawBytes:rawBytes},true,nil
}

// RetentionCustodyWitness is a trusted authority's exact evidence result.
// Complete requires a digest of the requested members and their immutable
// sender claim/transfer identities, not merely a producer-local release.
type RetentionCustodyWitness struct{
 Complete bool
 ProofSHA256 string
}
type RetentionCustodyVerifier func(context.Context,RetentionEvidenceLane,[]spool.ReleasedBatch)(RetentionCustodyWitness,error)

// IndependentRetentionProof binds both checkpoint receipts, original
// source interval and the corresponding durable sender custody proofs.
// It is read-only eligibility evidence, not a raw deletion transaction.
type IndependentRetentionProof struct{
 Version string
 Group RetentionGroup
 SourceCustodySHA256 string
 ObservationCustodySHA256 string
 SHA256 string
}

func VerifyIndependentRetentionCustody(ctx context.Context,source,state string,before Cursor,verify RetentionCustodyVerifier)(IndependentRetentionProof,bool,error){
 var zero IndependentRetentionProof
 if ctx==nil||verify==nil{return zero,false,ErrRetentionNotAuthorized}
 p:=IndependentRetentionProof{Version:"fi-usn-independent-retention-proof/1"}
 seen:=map[RetentionEvidenceLane]bool{}
 group,ok,err:=CheckIndependentRetentionGroup(ctx,source,state,before,func(ctx context.Context,lane RetentionEvidenceLane,members []spool.ReleasedBatch)(bool,error){
  if seen[lane]||len(members)==0||(lane!=RetentionSourceLane&&lane!=RetentionObservationLane){return false,ErrCorrupt}
  seen[lane]=true
  w,err:=verify(ctx,lane,members)
  if err!=nil{return false,err}
  if !w.Complete{
   if w.ProofSHA256!=""{return false,ErrCorrupt}
   return false,nil
  }
  if !validCaptureSHA256(w.ProofSHA256){return false,ErrCorrupt}
  if lane==RetentionSourceLane{p.SourceCustodySHA256=w.ProofSHA256}else{p.ObservationCustodySHA256=w.ProofSHA256}
  return true,nil
 })
 if err!=nil||!ok{return zero,false,err}
 if !seen[RetentionSourceLane]||(group.ObservationMembers>0)!=seen[RetentionObservationLane]{return zero,false,ErrCorrupt}
 if err:=ctx.Err();err!=nil{return zero,false,err}
 p.Group=group
 raw,err:=json.Marshal(p)
 if err!=nil{return zero,false,err}
 sum:=sha256.Sum256(raw)
 p.SHA256=hex.EncodeToString(sum[:])
 return p,true,nil
}

// sourceOnlyRetentionSeed is intentionally restricted to a sealed bounded
// native source. A missing observation path cannot turn a governed source
// into a source-only source. Authority-side installed placement must also
// prove that the source has no governed lane before selecting this policy.
func sourceOnlyRetentionSeed(source string,before Cursor)(BoundedSourceSeed,error){
 s,err:=ReadBoundedSourceSeed(source)
 if err!=nil{return BoundedSourceSeed{},errors.Join(err,ErrRetentionNotAuthorized)}
 if filepath.Base(source)!=s.Source.ScopeID||len(s.MonitoredRoots)!=1||!sameIdentity(s.Source,before)||!cursorAtOrBefore(s.Source.NextUSN,before.NextUSN){
  return BoundedSourceSeed{},ErrRetentionNotAuthorized
 }
 return s,nil
}
func sourceOnlyRetentionDigest(s BoundedSourceSeed,r groupReceipt)(string,error){
 if err:=ValidateBoundedSourceSeed(s);err!=nil{return "",err}
 if len(s.MonitoredRoots)!=1||!validCaptureSHA256(r.SHA256){return "",ErrRetentionNotAuthorized}
 // Domain separation makes this explicit no-observation policy
 // distinguishable from an independently committed observation receipt.
 return retentionHash([]byte("FI-USN-source-only-retention/1:"+s.WitnessSHA256+":"+r.SHA256)),nil
}
