// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package transportsender

import (
 "context"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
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
}

// verifyCoveredPoolClaim proves a closed claim remains in durable compressed
// custody, or has a durable exact receiver acknowledgement. The caller must
// coordinate exclusive access to this work item against delivery/reclamation.
// The ACK path requires no local payload and permits normal pool draining.
func verifyCoveredPoolClaim(ctx context.Context,pool,dir string,c IndependentClaim,r independentPoolHandoff)error{
 d,err:=readIndependentDelivery(dir,c)
 if err==nil{
  if d.Transfer!=r.Transfer{return errors.New("FI custody coverage ACK differs from admitted transfer")}
  return nil
 }
 if !errors.Is(err,os.ErrNotExist){return err}
 p,err:=transportgeneration.LoadSealedGeneration(filepath.Join(pool,"generation-"+c.GenerationID))
 if err!=nil{return err}
 if err:=verifyIndependentSealedMembership(ctx,c,p);err!=nil{return err}
 t,err:=transportgeneration.WritePublishedGeneration(io.Discard,p)
 if err!=nil{return err}
 if t!=r.Transfer{return errors.New("FI custody coverage signed transfer differs")}
 return nil
}

// VerifyPoolCheckpointCoverage checks all exact checkpoint members, across
// any number of closed rollover generations, without requiring a receiver
// acknowledgement. A missing member is incomplete coverage, not corruption.
// An altered, conflicting or multiply claimed member is an error. Only
// generations containing requested members are decoded, at most once each.
// The caller must hold admitted sender ownership and serialize this read
// against delivery/reclamation for the affected lane. It must not hold a
// producer publication lock or a global storage reservation lock.
func VerifyPoolCheckpointCoverage(ctx context.Context,source,claimRoot,pool,sourceID string,members []spool.ReleasedBatch)(PoolCheckpointCoverage,error){
 var zero PoolCheckpointCoverage
 if ctx==nil||sourceID==""||len(members)==0||len(members)>spool.MaxCheckpointReleaseMembers{
  return zero,errors.New("FI custody coverage requires exact nonempty checkpoint membership")
 }
 if err:=ctx.Err();err!=nil{return zero,err}
 if err:=verifyIndependentClaimRoots(source,claimRoot);err!=nil{return zero,err}
 for _,local:=range []string{source,claimRoot}{
  if err:=verifyIndependentPoolRoots(local,pool);err!=nil{return zero,err}
 }
 requested:=map[string]spool.ReleasedBatch{}
 for _,m:=range members{
  ref,err:=spool.ReleasedBatchReference("batch-"+m.BatchID+".manifest.json",m.ManifestSHA256,m.DataSHA256,m.RecordCount)
  key:=strings.ToLower(m.BatchID)
  if err!=nil||ref!=m{return zero,errors.New("FI custody coverage member invalid")}
  if _,ok:=requested[key];ok{return zero,errors.New("FI custody coverage duplicate checkpoint member")}
  requested[key]=m
 }
 works,err:=ListIndependentPoolWork(claimRoot,sourceID)
 if err!=nil{return zero,err}
 covered:=map[string]bool{}
 generations:=0
 for _,w:=range works{
  if err:=ctx.Err();err!=nil{return zero,err}
  dir,c,r,err:=verifyClosedPoolWork(w,sourceID)
  if err!=nil{return zero,err}
  if err:=verifyIndependentClaimSource(c,source);err!=nil{return zero,err}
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
  for _,key:=range matched{covered[key]=true}
  generations++
 }
 result:=PoolCheckpointCoverage{Generations:generations}
 for _,m:=range members{
  if !covered[strings.ToLower(m.BatchID)]{result.Missing=append(result.Missing,m)}
 }
 result.Complete=len(result.Missing)==0
 return result,nil
}
