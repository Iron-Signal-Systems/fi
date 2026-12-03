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
 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

func TestAccountedPoolStageAndReclaim(t *testing.T){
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
 releaseClaimFixtures(t,lane.Spool,w.FinalizedBatches())
 claim,found,err:=NextIndependentClaim(ctx,lane.Spool,lane.ClaimRoot,sourceID,1<<20)
 if err!=nil||!found{t.Fatalf("claim: %v",err)}
 key,cert:=testTransportGenerationSigningIdentity(t,sourceID)
 g,err:=SealIndependentClaim(ctx,lane.Spool,lane.ClaimRoot,GenerationSealConfig{SourceID:sourceID,BatchSigner:key,BatchSigningCertificate:cert,MaxCanonicalBytes:1<<20,MaxEncodedBytes:1<<20})
 if err!=nil{t.Fatal(err)}
 size,err:=poolGenerationSize(g)
 if err!=nil{t.Fatal(err)}
 var used uint64
 deny:=true
 poisoned:=false
 c:=IndependentPoolSchedule{Pool:pool,SourceID:sourceID,Accounting:&IndependentPoolAccounting{
  Reserve:func(n uint64)(func(uint64)error,error){
   if deny{return nil,ErrIndependentPoolCapacity}
   if n!=size{t.Fatal("incorrect reservation")}
   return func(actual uint64)error{used+=actual;return nil},nil
  },
  CreditReclamation:func(n uint64)error{if n>used{t.Fatal("overcredit")};used-=n;return nil},
  Poison:func()error{poisoned=true;return errors.New("poisoned")},
 }}
 if err:=stageAccountedPoolGeneration(ctx,c,lane,claim.GenerationID,size);!errors.Is(err,ErrIndependentPoolCapacity){t.Fatalf("capacity rejection: %v",err)}
 if used!=0||poisoned{t.Fatal("capacity denial mutated accounting")}
 if _,err:=os.Stat(w.FinalizedBatches()[0].DataPath);err!=nil{t.Fatal("capacity denial lost source")}
 deny=false
 if err:=stageAccountedPoolGeneration(ctx,c,lane,claim.GenerationID,size);err!=nil{t.Fatal(err)}
 if used!=size{t.Fatalf("charged %d, want %d",used,size)}
 work,err:=CloseIndependentPoolClaim(ctx,lane.Spool,lane.ClaimRoot,pool,sourceID)
 if err!=nil{t.Fatal(err)}
 if err:=reclaimAccountedPoolGeneration(ctx,c,work);err==nil{t.Fatal("reclaimed unacknowledged work")}
 if used!=size||poisoned{t.Fatal("unacknowledged reclaim changed accounting")}
 p,err:=transportgeneration.LoadSealedGeneration(filepath.Join(pool,"generation-"+work.GenerationID))
 if err!=nil{t.Fatal(err)}
 offer,err:=transportgeneration.OfferFromPublished(p)
 if err!=nil{t.Fatal(err)}
 decision,err:=transportgeneration.NewDecision(offer,true,"")
 if err!=nil{t.Fatal(err)}
 transfer:=exactTransportGenerationResult(t,TransportGeneration{GenerationID:work.GenerationID,GenerationDir:p.DirectoryPath,Published:p})
 ack,err:=transportgeneration.NewAcknowledgement(transportgeneration.AcknowledgementOutcomeRecorded,transfer)
 if err!=nil{t.Fatal(err)}
 if _,err:=DeliverClosedPoolGeneration(ctx,pool,sourceID,work,newScriptedGenerationStream(t,decision,&ack));err!=nil{t.Fatal(err)}
 if err:=reclaimAccountedPoolGeneration(ctx,c,work);err!=nil{t.Fatal(err)}
 if used!=0||poisoned{t.Fatal("ACK did not free exact capacity")}
 if err:=reclaimAccountedPoolGeneration(ctx,c,work);err!=nil||used!=0{t.Fatalf("replay credited twice: %v",err)}
}

func TestPoolOccupancyIncludesInterruptedStages(t *testing.T){
 root:=t.TempDir()
 for _,d:=range []string{"generation-target",".pool-stage-target-incomplete","generation-peer"}{
  path:=filepath.Join(root,d)
  if err:=os.Mkdir(path,0700);err!=nil{t.Fatal(err)}
  if err:=os.WriteFile(filepath.Join(path,"payload"),make([]byte,32),0600);err!=nil{t.Fatal(err)}
 }
 got,err:=poolGenerationOccupancy(root,"target")
 if err!=nil||got!=64{t.Fatalf("partial stages were not charged: %d %v",got,err)}
}

func TestPoolReclamationDelegatesWithoutLocalDeletion(t *testing.T){
 root:=t.TempDir()
 generation:=filepath.Join(root,"generation-fixture")
 if err:=os.Mkdir(generation,0700);err!=nil{t.Fatal(err)}
 path:=filepath.Join(generation,"payload")
 if err:=os.WriteFile(path,[]byte("retain"),0600);err!=nil{t.Fatal(err)}
 called:=0
 w:=IndependentPoolWork{ClaimRoot:filepath.Join(root,"claims"),GenerationID:"fixture"}
 c:=IndependentPoolSchedule{Pool:root,Accounting:&IndependentPoolAccounting{
  Reserve:func(uint64)(func(uint64)error,error){t.Fatal("unexpected reserve");return nil,nil},
  Poison:func()error{t.Fatal("unexpected poison");return nil},
  ReclaimGeneration:func(_ context.Context,got IndependentPoolWork)error{called++;if got!=w{t.Fatal("wrong work")};return nil},
 }}
 if err:=reclaimAccountedPoolGeneration(context.Background(),c,w);err!=nil{t.Fatal(err)}
 if called!=1{t.Fatal("authority not invoked")}
 if _,err:=os.Stat(path);err!=nil{t.Fatal("local sender removed payload")}
 c.Accounting.CreditReclamation=func(uint64)error{return nil}
 if err:=c.Accounting.validate();err==nil{t.Fatal("mixed authority and arbitrary credit accepted")}
}
