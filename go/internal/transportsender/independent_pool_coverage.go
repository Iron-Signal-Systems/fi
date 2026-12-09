// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package transportsender

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "sort"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

// PoolCheckpointCoverage is an authority-side result, not an authorization
// to delete a raw capture segment. The producer must separately establish
// raw source conservation and all independent observation obligations.
// Only the trusted sender/broker may run this verifier on its private
// admitted claim roots. Do not grant producers access to the shared pool.
type PoolCheckpointCoverage struct{
 Complete bool
 Missing []spool.ReleasedBatch
 Generations int
 // ProofSHA256 binds the exact ordered-independent checkpoint set to
 // immutable closed claim and transfer identities. Empty on partial coverage.
 ProofSHA256 string
}

// verifyCoveredPoolClaim proves a closed claim remains in durable compressed
// custody, or has a durable exact receiver acknowledgement. The caller must
// coordinate exclusive access to this work item against delivery/reclamation.
// The ACK path requires no local payload and permits normal pool draining.
func verifyCoveredPoolClaim(ctx context.Context,pool,dir string,c IndependentClaim,r independentPoolHandoff)error{
 return verifyCoverageDuringDelivery(ctx,func()(bool,error){
  d,err:=readClosedPoolAcknowledgedTransfer(dir,c,r)
  if errors.Is(err,os.ErrNotExist){return false,nil}
  if err!=nil{return false,err}
  if d!=r.Transfer{return false,errors.New("FI custody coverage ACK differs from admitted transfer")}
  return true,nil
 },func()error{
  p,err:=transportgeneration.LoadSealedGeneration(filepath.Join(pool,"generation-"+c.GenerationID))
  if err!=nil{return err}
  if err:=verifyIndependentSealedMembership(ctx,c,p);err!=nil{return err}
  t,err:=transportgeneration.WritePublishedGeneration(io.Discard,p)
  if err!=nil{return err}
  if t!=r.Transfer{return errors.New("FI custody coverage signed transfer differs")}
  return nil
 })
}

// Compressed custody can transition to ACK custody while being read.
// The ACK is committed before sender/authority removal; a failed payload
// read is therefore recoverable ONLY by a new exact durable ACK read.
// This does not excuse an invalid ACK, cancellation or absent custody.
func verifyCoverageDuringDelivery(ctx context.Context,ack func()(bool,error),payload func()error)error{
 if ctx==nil||ack==nil||payload==nil{return errors.New("FI custody coverage callbacks missing")}
 if err:=ctx.Err();err!=nil{return err}
 ok,err:=ack()
 if err!=nil||ok{return err}
 bodyErr:=payload()
 if err:=ctx.Err();err!=nil{return err}
 if bodyErr==nil{return nil}
 ok,err=ack()
 if err!=nil{return errors.Join(bodyErr,err)}
 if ok{return nil}
 return bodyErr
}

type checkpointCoverageClaim struct{
 GenerationID string `json:"generation_id"`
 ClaimSHA256 string `json:"claim_sha256"`
 Transfer transportgeneration.TransferResult `json:"transfer"`
}
type checkpointCoverageWitness struct{
 Version string `json:"version"`
 SourceID string `json:"source_id"`
 Members []spool.ReleasedBatch `json:"members"`
 Claims []checkpointCoverageClaim `json:"claims"`
}
func checkpointCoverageDigest(sourceID string,members []spool.ReleasedBatch,claims []checkpointCoverageClaim)(string,error){
 w:=checkpointCoverageWitness{
  Version:"fi-pool-checkpoint-coverage/1",SourceID:sourceID,
  Members:append([]spool.ReleasedBatch(nil),members...),Claims:append([]checkpointCoverageClaim(nil),claims...),
 }
 sort.Slice(w.Members,func(i,j int)bool{return w.Members[i].BatchID<w.Members[j].BatchID})
 sort.Slice(w.Claims,func(i,j int)bool{return w.Claims[i].GenerationID<w.Claims[j].GenerationID})
 raw,err:=json.Marshal(w)
 if err!=nil{return "",err}
 sum:=sha256.Sum256(raw)
 return hex.EncodeToString(sum[:]),nil
}

// VerifyPoolCheckpointCoverage checks all exact checkpoint members, across
// any number of closed rollover generations, without requiring a receiver
// acknowledgement. A missing member is incomplete coverage, not corruption.
// An altered, conflicting or multiply claimed member is an error. Only
// generations containing requested members are decoded, at most once each.
// The caller must hold admitted authority/sender ownership and exclude
// closed-receipt compaction. Delivery and ACK-gated payload retirement may
// proceed concurrently: an exact durable ACK is the only fallback for a
// failed compressed read. No producer publication or global reservation lock.
func VerifyPoolCheckpointCoverage(ctx context.Context,source,claimRoot,pool,sourceID string,members []spool.ReleasedBatch)(PoolCheckpointCoverage,error){
 return VerifyPoolCheckpointCoverageRoutes(ctx,[]IndependentPoolLane{{Spool:source,ClaimRoot:claimRoot}},pool,sourceID,members)
}

// VerifyPoolCheckpointCoverageRoutes binds a single checkpoint across
// the admitted physical locations of ONE producer and source volume.
// Duplicate claims across locations are contradictions, not extra coverage.
func VerifyPoolCheckpointCoverageRoutes(ctx context.Context,routes []IndependentPoolLane,pool,sourceID string,members []spool.ReleasedBatch)(PoolCheckpointCoverage,error){
 var zero PoolCheckpointCoverage
 if ctx==nil||sourceID==""||len(routes)==0||len(routes)>2||len(members)==0||len(members)>spool.MaxCheckpointReleaseMembers{
  return zero,errors.New("FI custody coverage requires exact nonempty checkpoint membership")
 }
 if err:=ctx.Err();err!=nil{return zero,err}
 seenRoots:=map[string]bool{}
 for _,route:=range routes{
  if err:=verifyIndependentClaimRoots(route.Spool,route.ClaimRoot);err!=nil{return zero,err}
  for _,local:=range []string{route.Spool,route.ClaimRoot}{
   if err:=verifyIndependentPoolRoots(local,pool);err!=nil{return zero,err}
   key:=strings.ToLower(filepath.Clean(local))
   if seenRoots[key]{return zero,errors.New("FI custody coverage routes overlap")}
   seenRoots[key]=true
  }
 }
 requested:=map[string]spool.ReleasedBatch{}
 for _,m:=range members{
  ref,err:=spool.ReleasedBatchReference("batch-"+m.BatchID+".manifest.json",m.ManifestSHA256,m.DataSHA256,m.RecordCount)
  key:=strings.ToLower(m.BatchID)
  if err!=nil||ref!=m{return zero,errors.New("FI custody coverage member invalid")}
  if _,ok:=requested[key];ok{return zero,errors.New("FI custody coverage duplicate checkpoint member")}
  requested[key]=m
 }
 covered:=map[string]bool{}
 seenGenerations:=map[string]bool{}
 generations:=0
 var claims []checkpointCoverageClaim
 for _,route:=range routes{
 works,err:=ListIndependentPoolWork(route.ClaimRoot,sourceID)
 if err!=nil{return zero,err}
 for _,w:=range works{
  if seenGenerations[w.GenerationID]{return zero,errors.New("FI custody generation exists in multiple admitted routes")}
  seenGenerations[w.GenerationID]=true
  if err:=ctx.Err();err!=nil{return zero,err}
  dir,c,r,err:=verifyClosedPoolWork(w,sourceID)
  if err!=nil{return zero,err}
  if err:=verifyIndependentClaimSource(c,route.Spool);err!=nil{return zero,err}
  var matched []string
  for _,m:=range c.Members{
   key:=strings.ToLower(m.BatchID)
   want,ok:=requested[key]
   if !ok{continue}
   actual:=spool.ReleasedBatch{BatchID:m.BatchID,ManifestSHA256:m.ManifestSHA256,DataSHA256:m.DataSHA256,RecordCount:m.RecordCount}
   if actual!=want{return zero,fmt.Errorf("FI custody coverage member %q differs from checkpoint",m.BatchID)}
   if covered[key]{return zero,fmt.Errorf("FI custody coverage member %q belongs to multiple generations",m.BatchID)}
   matched=append(matched,key)
  }
  if len(matched)==0{continue}
  if err:=verifyCoveredPoolClaim(ctx,pool,dir,c,r);err!=nil{return zero,err}
  // Closed membership and handoff are immutable across ACK publication.
  // Re-read them before accepting coverage; never bind a changed receipt.
  _,after,receipt,err:=verifyClosedPoolWork(w,sourceID)
  if err!=nil{return zero,err}
  digest,err:=independentClaimDigest(after)
  if err!=nil||digest!=r.ClaimSHA256||receipt!=r{return zero,errors.Join(err,errors.New("FI closed custody receipt changed during coverage verification"))}
  claims=append(claims,checkpointCoverageClaim{GenerationID:c.GenerationID,ClaimSHA256:r.ClaimSHA256,Transfer:r.Transfer})
  for _,key:=range matched{covered[key]=true}
  generations++
 }
 }
 result:=PoolCheckpointCoverage{Generations:generations}
 for _,m:=range members{
  if !covered[strings.ToLower(m.BatchID)]{result.Missing=append(result.Missing,m)}
 }
 result.Complete=len(result.Missing)==0
 if result.Complete{
  var err error
  result.ProofSHA256,err=checkpointCoverageDigest(sourceID,members,claims)
  if err!=nil{return zero,err}
 }
 return result,nil
}
