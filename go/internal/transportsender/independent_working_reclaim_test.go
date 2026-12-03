// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package transportsender

import (
 "context"
 "errors"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func TestDelegatedWorkingReclamationRetainsCopiesUntilAuthorityCompletes(t *testing.T){
 ctx:=context.Background()
 root:=t.TempDir()
 lane:=IndependentPoolLane{ID:"collector",Spool:filepath.Join(root,"producer","spool"),ClaimRoot:filepath.Join(root,"claims")}
 pool:=filepath.Join(root,"pool")
 for _,p:=range []string{lane.ClaimRoot,pool}{if err:=os.MkdirAll(p,0700);err!=nil{t.Fatal(err)}}
 const source="iss-fs-01.iss.local"
 w,err:=spool.NewWriter(lane.Spool,10,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
 if err!=nil{t.Fatal(err)}
 if err:=w.Append("Fixture","scope",map[string]int{"i":1});err!=nil{t.Fatal(err)}
 if err:=w.Close();err!=nil{t.Fatal(err)}
 releaseClaimFixtures(t,lane.Spool,w.FinalizedBatches())
 claim,found,err:=NextIndependentClaim(ctx,lane.Spool,lane.ClaimRoot,source,1<<20)
 if err!=nil||!found{t.Fatalf("claim: %v",err)}
 key,cert:=testTransportGenerationSigningIdentity(t,source)
 g,err:=SealIndependentClaim(ctx,lane.Spool,lane.ClaimRoot,GenerationSealConfig{SourceID:source,BatchSigner:key,BatchSigningCertificate:cert,MaxCanonicalBytes:1<<20,MaxEncodedBytes:1<<20})
 if err!=nil{t.Fatal(err)}
 size,err:=poolGenerationSize(g);if err!=nil{t.Fatal(err)}
 if _,err:=StageIndependentPoolGeneration(ctx,lane.ClaimRoot,pool,source,size);err!=nil{t.Fatal(err)}
 if _,err:=InspectWorkingReclamation(ctx,pool,source,lane,claim.GenerationID);err==nil{t.Fatal("premature reclamation admitted")}
 deny:=errors.New("authority unavailable")
 a:=&IndependentWorkingAccounting{Reserve:func(uint64)(func(uint64)error,error){return func(uint64)error{return nil},nil},Poison:func()error{t.Fatal("unexpected poison");return nil},ReclaimWorking:func(context.Context,string)error{return deny}}
 if _,err:=closeIndependentPoolClaimAccounted(ctx,lane.Spool,lane.ClaimRoot,pool,source,a);!errors.Is(err,deny){t.Fatalf("denial: %v",err)}
 proof,err:=InspectWorkingReclamation(ctx,pool,source,lane,claim.GenerationID)
 if err!=nil||!proof.RetiredSource||!proof.Snapshot||!proof.Sealed{t.Fatalf("copies not retained: %+v %v",proof,err)}
 dir:=independentClaimDir(lane.ClaimRoot)
 extra:=filepath.Join(dir,"snapshot","foreign")
 if err:=os.WriteFile(extra,[]byte("retain"),0600);err!=nil{t.Fatal(err)}
 if err:=ReclaimTransferredWorkingCopies(ctx,pool,source,lane,claim.GenerationID);err==nil{t.Fatal("foreign file admitted")}
 if _,err:=os.Stat(extra);err!=nil{t.Fatal("foreign artifact removed")}
 if err:=os.Remove(extra);err!=nil{t.Fatal(err)}
 calls:=0
 a.ReclaimWorking=func(ctx context.Context,id string)error{
  calls++
  if err:=ReclaimTransferredWorkingCopies(ctx,pool,source,lane,id);err!=nil{return err}
  proof,err:=InspectWorkingReclamation(ctx,pool,source,lane,id)
  if err!=nil||proof.RetiredSource||proof.Snapshot||proof.Sealed{t.Fatalf("post reclaim %+v %v",proof,err)}
  return ReclaimTransferredWorkingCopies(ctx,pool,source,lane,id)
 }
 work,err:=closeIndependentPoolClaimAccounted(ctx,lane.Spool,lane.ClaimRoot,pool,source,a)
 if err!=nil||work.GenerationID!=claim.GenerationID||calls!=1{t.Fatalf("close %+v %d %v",work,calls,err)}
 if _,err:=os.Stat(filepath.Join(pool,"generation-"+claim.GenerationID));err!=nil{t.Fatal("compressed custody removed without ACK")}
}
