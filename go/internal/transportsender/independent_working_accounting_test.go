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

func TestAccountedSenderReceiptCapacityAndReplay(t *testing.T){
 dir:=t.TempDir()
 deny:=true
 calls:=0
 var used uint64
 denied:=errors.New("receipt capacity denied")
 a:=&IndependentWorkingAccounting{Reserve:func(n uint64)(func(uint64)error,error){
  calls++
  if deny{return nil,denied}
  return func(actual uint64)error{if actual!=n{t.Fatal("receipt settlement differs")};used+=actual;return nil},nil
 },Poison:func()error{t.Fatal("unexpected poison");return nil}}
 receipt:=independentPoolHandoff{Version:independentPoolHandoffVersion,ClaimSHA256:strings.Repeat("a",64)}
 if err:=persistPoolHandoffAccounted(dir,poolHandoffName,receipt,a);!errors.Is(err,denied){t.Fatalf("denial: %v",err)}
 entries,err:=os.ReadDir(dir);if err!=nil||len(entries)!=0{t.Fatal("denied receipt mutated namespace")}
 deny=false
 if err:=persistPoolHandoffAccounted(dir,poolHandoffName,receipt,a);err!=nil{t.Fatal(err)}
 info,err:=os.Stat(filepath.Join(dir,poolHandoffName));if err!=nil||used!=uint64(info.Size()){t.Fatalf("receipt charge %d %v",used,err)}
 if err:=persistPoolHandoffAccounted(dir,poolHandoffName,receipt,a);err!=nil||calls!=2{t.Fatalf("receipt replay charged: %d %v",calls,err)}
}

func TestWorkingGenerationCeilingPreservesTwoCopiesAndMetadata(t *testing.T){
 const budget=uint64(100<<20)
 limit,err:=WorkingGenerationCeiling(budget,1<<30)
 if err!=nil||limit!=46<<20{t.Fatalf("derived ceiling: %d %v",limit,err)}
 if limit*2+(8<<20)>budget{t.Fatal("ceiling consumed transaction metadata reserve")}
 limit,err=WorkingGenerationCeiling(budget,32<<20)
 if err!=nil||limit!=32<<20{t.Fatalf("configured ceiling: %d %v",limit,err)}
 for _,n:=range []uint64{0,8<<20,(8<<20)+256}{
  if _,err:=WorkingGenerationCeiling(n,1<<30);err==nil{t.Fatal("insufficient budget admitted")}
 }
}
