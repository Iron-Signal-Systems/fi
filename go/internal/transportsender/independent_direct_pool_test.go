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

func TestDirectPoolRolloverPreservesOriginalOnCapacityDenialAndAvoidsCopies(t *testing.T){
 ctx:=context.Background()
 root:=t.TempDir()
 lane:=IndependentPoolLane{ID:"collector",Spool:filepath.Join(root,"producer","spool"),ClaimRoot:filepath.Join(root,"claims")}
 pool:=filepath.Join(root,"pool")
 for _,p:=range []string{lane.ClaimRoot,pool}{if err:=os.MkdirAll(p,0700);err!=nil{t.Fatal(err)}}
 const sourceID="iss-fs-01.iss.local"
 w,err:=spool.NewWriter(lane.Spool,10,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
 if err!=nil{t.Fatal(err)}
 if err:=w.Append("Fixture","scope",map[string]int{"i":1});err!=nil{t.Fatal(err)}
 if err:=w.Close();err!=nil{t.Fatal(err)}
 batches:=w.FinalizedBatches()
 releaseClaimFixtures(t,lane.Spool,batches)
 key,cert:=testTransportGenerationSigningIdentity(t,sourceID)
 var poolUsed uint64
 deny:=true
 poison:=func()error{t.Error("unexpected poison");return errors.New("poison")}
 working:=&IndependentWorkingAccounting{DirectPool:true,TransactionBudget:32<<20,
  Reserve:func(n uint64)(func(uint64)error,error){if n>4<<20{t.Fatal("unexpected working payload reservation")};return func(actual uint64)error{if actual>n{t.Fatal("working overrun")};return nil},nil},
  Poison:poison,
  ReclaimWorking:func(ctx context.Context,id string)error{
   proof,err:=InspectWorkingReclamation(ctx,pool,sourceID,lane,id)
   if err!=nil{return err}
   if proof.Snapshot||proof.Sealed||!proof.RetiredSource{t.Fatal("direct pool created unnecessary copies")}
   return ReclaimTransferredWorkingCopies(ctx,pool,sourceID,lane,id)
  },
 }
 schedule:=IndependentPoolSchedule{Pool:pool,SourceID:sourceID,MaxPoolBytes:50<<20,MaxGenerationBytes:8<<20,
  Working:map[string]*IndependentWorkingAccounting{lane.ID:working},
  Accounting:&IndependentPoolAccounting{Reserve:func(n uint64)(func(uint64)error,error){
   if deny{return nil,ErrIndependentPoolCapacity}
   if n>=8<<20{t.Fatal("tiny claim reserved full generation ceiling")}
   return func(actual uint64)error{if actual>n{t.Fatal("pool overrun")};poolUsed+=actual;return nil},nil
  },CreditReclamation:func(uint64)error{return nil},Poison:poison},
  SealDirect:func(ctx context.Context,l IndependentPoolLane,limit uint64)(TransportGeneration,error){
   return SealIndependentClaimDirect(ctx,l.Spool,l.ClaimRoot,pool,GenerationSealConfig{SourceID:sourceID,BatchSigner:key,BatchSigningCertificate:cert,MaxCanonicalBytes:limit,MaxEncodedBytes:limit})
  },
 }
 if err:=rolloverIndependentPoolLane(ctx,schedule,lane,nil);!errors.Is(err,ErrIndependentPoolCapacity){t.Fatalf("expected capacity denial: %v",err)}
 c,err:=loadIndependentClaimIntent(independentClaimDir(lane.ClaimRoot));if err!=nil||!c.DirectPool{t.Fatalf("missing direct intent: %v",err)}
 for _,b:=range batches{if _,err:=spool.VerifyManifest(b.ManifestPath);err!=nil{t.Fatal("source lost before durable pool handoff",err)}}
 if poolUsed!=0{t.Fatal("capacity rejection charged pool")}
 for _,name:=range []string{"snapshot","sealed"}{if _,err:=os.Stat(filepath.Join(independentClaimDir(lane.ClaimRoot),name));!os.IsNotExist(err){t.Fatal("unexpected working copy",name)}}
 deny=false
 if err:=rolloverIndependentPoolLane(ctx,schedule,lane,nil);err!=nil{t.Fatal(err)}
 works,err:=ListIndependentPoolWork(lane.ClaimRoot,sourceID)
 if err!=nil||len(works)!=1||works[0].GenerationID!=c.GenerationID{t.Fatalf("claim replay changed identity: %v %v",works,err)}
 if _,err:=ExactPoolTransfer(pool,sourceID,works[0]);err!=nil{t.Fatal(err)}
 if poolUsed==0{t.Fatal("pool not charged")}
 for _,b:=range batches{if _,err:=os.Stat(b.DataPath);!os.IsNotExist(err){t.Fatal("original retained after custody transfer")}}
}

func TestSpilloverDirectPoolRolloverPreservesOriginalAndRecovers(t *testing.T){
 ctx:=context.Background()
 root:=t.TempDir()
 pool:=filepath.Join(root,"pool")
 part:=filepath.Join(pool,".fi-spillover","g-collector")
 lane:=IndependentPoolLane{ID:"G-collector-spillover",Spool:filepath.Join(part,"spool"),ClaimRoot:filepath.Join(part,"generation-raw")}
 original:=filepath.Join(root,"producer","spool")
 for _,p:=range []string{lane.ClaimRoot,pool}{if err:=os.MkdirAll(p,0700);err!=nil{t.Fatal(err)}}
 const sourceID="iss-fs-01.iss.local"
 primary,err:=spool.NewWriter(original,10,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
 if err!=nil{t.Fatal(err)}
 if err:=primary.Close();err!=nil{t.Fatal(err)}
 w,err:=spool.NewWriter(lane.Spool,10,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
 if err!=nil{t.Fatal(err)}
 if err:=w.Append("Fixture","scope",map[string]int{"i":1});err!=nil{t.Fatal(err)}
 if err:=w.Close();err!=nil{t.Fatal(err)}
 batches:=w.FinalizedBatches()
 releaseClaimFixtures(t,original,batches)
 key,cert:=testTransportGenerationSigningIdentity(t,sourceID)
 var poolUsed uint64
 deny:=true
 poison:=func()error{t.Error("unexpected poison");return errors.New("poison")}
 working:=&IndependentWorkingAccounting{DirectPool:true,TransactionBudget:32<<20,
  Reserve:func(n uint64)(func(uint64)error,error){if n>4<<20{t.Fatal("unexpected working payload reservation")};return func(actual uint64)error{if actual>n{t.Fatal("working overrun")};return nil},nil},
  Poison:poison,
  ReclaimWorking:func(ctx context.Context,id string)error{
   proof,err:=InspectWorkingReclamation(ctx,pool,sourceID,lane,id)
   if err!=nil{return err}
   if proof.Snapshot||proof.Sealed||!proof.RetiredSource{t.Fatal("direct pool created unnecessary copies")}
   return ReclaimTransferredWorkingCopies(ctx,pool,sourceID,lane,id)
  },
 }
 schedule:=IndependentPoolSchedule{Pool:pool,SourceID:sourceID,MaxPoolBytes:50<<20,MaxGenerationBytes:8<<20,
  Working:map[string]*IndependentWorkingAccounting{lane.ID:working},
  SpilloverReleaseSources:map[string]string{lane.ID:original},
  Accounting:&IndependentPoolAccounting{Reserve:func(n uint64)(func(uint64)error,error){
   if deny{return nil,ErrIndependentPoolCapacity}
   if n>=8<<20{t.Fatal("tiny claim reserved full generation ceiling")}
   return func(actual uint64)error{if actual>n{t.Fatal("pool overrun")};poolUsed+=actual;return nil},nil
  },CreditReclamation:func(uint64)error{return nil},Poison:poison},
  SealDirect:func(ctx context.Context,l IndependentPoolLane,limit uint64)(TransportGeneration,error){
   return SealIndependentClaimDirect(ctx,l.Spool,l.ClaimRoot,pool,GenerationSealConfig{SourceID:sourceID,BatchSigner:key,BatchSigningCertificate:cert,MaxCanonicalBytes:limit,MaxEncodedBytes:limit})
  },
 }
 if err:=rolloverIndependentPoolLane(ctx,schedule,lane,nil);!errors.Is(err,ErrIndependentPoolCapacity){t.Fatalf("expected capacity denial: %v",err)}
 c,err:=loadIndependentClaimIntent(independentClaimDir(lane.ClaimRoot));if err!=nil||!c.DirectPool{t.Fatalf("missing direct intent: %v",err)}
 for _,b:=range batches{if _,err:=spool.VerifyManifest(b.ManifestPath);err!=nil{t.Fatal("source lost before durable pool handoff",err)}}
 if poolUsed!=0{t.Fatal("capacity rejection charged pool")}
 for _,name:=range []string{"snapshot","sealed"}{if _,err:=os.Stat(filepath.Join(independentClaimDir(lane.ClaimRoot),name));!os.IsNotExist(err){t.Fatal("unexpected working copy",name)}}
 deny=false
 if err:=rolloverIndependentPoolLane(ctx,schedule,lane,nil);err!=nil{t.Fatal(err)}
 works,err:=ListIndependentPoolWork(lane.ClaimRoot,sourceID)
 if err!=nil||len(works)!=1||works[0].GenerationID!=c.GenerationID{t.Fatalf("claim replay changed identity: %v %v",works,err)}
 if _,err:=ExactPoolTransfer(pool,sourceID,works[0]);err!=nil{t.Fatal(err)}
 if poolUsed==0{t.Fatal("pool not charged")}
 for _,b:=range batches{if _,err:=os.Stat(b.DataPath);!os.IsNotExist(err){t.Fatal("original retained after custody transfer")}}
}

func TestSpilloverPoolLeavesRejectUnreviewedOverlap(t *testing.T){
 pool:=t.TempDir()
 for _,parts:=range [][]string{
  {".fi-spillover","g-usn","spool"},
  {".fi-spillover","g-usn","generation-raw"},
  {".fi-spillover","g-usn","state"},
  {".fi-spillover","g-unknown","spool"},
  {".fi-spillover","g-usn","spool","nested"},
  {"generation-unrelated","spool"},
 }{
  path:=filepath.Join(append([]string{pool},parts...)...)
  if err:=os.MkdirAll(path,0700);err!=nil{t.Fatal(err)}
  valid:=len(parts)==3&&parts[1]=="g-usn"&&(parts[2]=="spool"||parts[2]=="generation-raw")
  if err:=verifyIndependentPoolRoots(path,pool);(err==nil)!=valid{t.Fatalf("unexpected admission %v: %v",parts,err)}
 }
}
