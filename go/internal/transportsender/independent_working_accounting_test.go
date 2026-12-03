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

func TestWorkingClaimAndSealCapacityDenialPreservesEvidence(t *testing.T){
 ctx:=context.Background()
 root:=t.TempDir()
 lane:=IndependentPoolLane{ID:"collector",Spool:filepath.Join(root,"producer","spool"),ClaimRoot:filepath.Join(root,"claims")}
 if err:=os.MkdirAll(lane.ClaimRoot,0700);err!=nil{t.Fatal(err)}
 w,err:=spool.NewWriter(lane.Spool,10,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
 if err!=nil{t.Fatal(err)}
 if err:=w.Append("Fixture","scope",map[string]int{"i":1});err!=nil{t.Fatal(err)}
 if err:=w.Close();err!=nil{t.Fatal(err)}
 releaseClaimFixtures(t,lane.Spool,w.FinalizedBatches())
 denied:=errors.New("working capacity exhausted")
 deny:=true
 var used uint64
 a:=&IndependentWorkingAccounting{Reserve:func(n uint64)(func(uint64)error,error){
  if deny{return nil,denied}
  return func(actual uint64)error{if actual>n{t.Fatal("overrun")};used+=actual;return nil},nil
 },Poison:func()error{t.Fatal("normal denial poisoned");return nil}}
 const source="iss-fs-01.iss.local"
 if _,found,err:=nextIndependentClaimAccounted(ctx,lane.Spool,lane.ClaimRoot,source,1<<20,nil,a);found||!errors.Is(err,denied){t.Fatalf("denial: %t %v",found,err)}
 entries,err:=os.ReadDir(lane.ClaimRoot);if err!=nil||len(entries)!=0{t.Fatal("claim written before admission")}
 deny=false
 claim,found,err:=nextIndependentClaimAccounted(ctx,lane.Spool,lane.ClaimRoot,source,1<<20,nil,a)
 if err!=nil||!found{t.Fatalf("claim: %v",err)}
 before,err:=senderPrivateFootprint(independentClaimDir(lane.ClaimRoot))
 if err!=nil||before==0||used!=before{t.Fatalf("intent settlement: %d %d %v",used,before,err)}
 key,cert:=testTransportGenerationSigningIdentity(t,source)
 calls:=0
 c:=IndependentPoolSchedule{MaxGenerationBytes:1<<20,Seal:func(ctx context.Context,l IndependentPoolLane)(TransportGeneration,error){
  calls++
  return SealIndependentClaim(ctx,l.Spool,l.ClaimRoot,GenerationSealConfig{SourceID:source,BatchSigner:key,BatchSigningCertificate:cert,MaxCanonicalBytes:1<<20,MaxEncodedBytes:1<<20})
 }}
 deny=true
 if _,err:=sealAccountedWorkingClaim(ctx,c,lane,claim,a);!errors.Is(err,denied)||calls!=0{t.Fatalf("seal denial: %v calls %d",err,calls)}
 deny=false
 if _,err:=sealAccountedWorkingClaim(ctx,c,lane,claim,a);err!=nil{t.Fatal(err)}
 after,err:=senderPrivateFootprint(independentClaimDir(lane.ClaimRoot))
 if err!=nil||used!=after||after<=before{t.Fatalf("seal growth: %d %d %v",used,after,err)}
 if _,err:=os.Stat(w.FinalizedBatches()[0].DataPath);err!=nil{t.Fatal("source removed before pool handoff")}
}
