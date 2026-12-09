// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package transportsender

import (
 "bytes"
 "context"
 "encoding/json"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

func TestRollingActiveClaimDirectSession(t *testing.T){
 ctx:=context.Background()
 root:=t.TempDir()
 source:=filepath.Join(root,"producer","spool")
 claims:=filepath.Join(root,"sender","claims")
 if err:=os.MkdirAll(claims,0700);err!=nil{t.Fatal(err)}
 w,err:=spool.NewWriter(source,10,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
 if err!=nil{t.Fatal(err)}
 if err:=w.Append("Fixture","scope",map[string]int{"i":1});err!=nil{t.Fatal(err)}
 if err:=w.Close();err!=nil{t.Fatal(err)}
 releaseClaimFixtures(t,source,w.FinalizedBatches())
 const sourceID="iss-fs-01.iss.local"
 c,found,err:=NextIndependentClaim(ctx,source,claims,sourceID,1<<20)
 if err!=nil||!found{t.Fatalf("claim: %t %v",found,err)}
 key,cert:=testTransportGenerationSigningIdentity(t,sourceID)
 cfg:=GenerationSealConfig{SourceID:sourceID,BatchSigner:key,BatchSigningCertificate:cert,MaxCanonicalBytes:1<<20,MaxEncodedBytes:1<<20}
 var reserved,settled uint64
 a:=&IndependentWorkingAccounting{Reserve:func(n uint64)(func(uint64)error,error){reserved+=n;return func(used uint64)error{settled+=used;return nil},nil},Poison:func()error{t.Fatal("unexpected poison");return nil}}
 denied:=&IndependentWorkingAccounting{Reserve:func(uint64)(func(uint64)error,error){return nil,ErrIndependentPoolCapacity},Poison:a.Poison}
 prepare:=func(config GenerationSealConfig,accounting *IndependentWorkingAccounting)(transportgeneration.SignedBatchInventory,error){return PrepareRollingActiveClaimInventory(ctx,source,claims,config,1<<20,1<<20,1<<20,accounting)}
 if _,err:=prepare(cfg,denied);err==nil{t.Fatal("inventory capacity denial ignored")}
 signed,err:=prepare(cfg,a)
 if err!=nil{t.Fatal(err)}
 before:=reserved
 retry,err:=prepare(GenerationSealConfig{SourceID:sourceID},a)
 if err!=nil{t.Fatal(err)}
 x,_:=json.Marshal(signed);y,_:=json.Marshal(retry)
 if !bytes.Equal(x,y)||reserved!=before{t.Fatal("retry changed inventory")}
 if _,err:=SealIndependentClaim(ctx,source,claims,cfg);err==nil{t.Fatal("native claim entered FIGT sealer")}
 lane:=IndependentPoolLane{ID:"fixture",Spool:source,ClaimRoot:claims}
 retire:=func()(RollingRetirementProof,error){return StageAcknowledgedRollingRetirement(ctx,lane,sourceID,c.GenerationID,1<<20,1<<20,1<<20)}
 if _,err:=retire();err==nil{t.Fatal("inventory alone authorized retirement")}
 session,err:=transportgeneration.NewRollingSenderSession(signed)
 if err!=nil{t.Fatal(err)}
 decision,err:=session.Reply(0,transportgeneration.RollingReplySend,"")
 if err!=nil{t.Fatal(err)}
 ack,err:=session.Reply(0,transportgeneration.RollingReplyRecorded,strings.Repeat("a",64))
 if err!=nil{t.Fatal(err)}
 var replies,wire bytes.Buffer
 if err:=transportgeneration.WriteRollingBatchReply(&replies,decision);err!=nil{t.Fatal(err)}
 if err:=transportgeneration.WriteRollingBatchReply(&replies,ack);err!=nil{t.Fatal(err)}
 raw:=replies.Bytes()
 deliver:=func(stream rollingFixtureStream)error{return DeliverRollingActiveClaimSession(ctx,source,claims,sourceID,stream,1<<20,1<<20,1<<20,1<<20,a)}
 if err:=deliver(rollingFixtureStream{bytes.NewReader(raw[:len(raw)-1]),&wire});err==nil{t.Fatal("partial reply accepted")}
 if _,err:=os.Stat(filepath.Join(independentClaimDir(claims),rollingDeliveryName));!os.IsNotExist(err){t.Fatal("partial ACK persisted")}
 wire.Reset()
 if err:=deliver(rollingFixtureStream{bytes.NewReader(raw),&wire});err!=nil{t.Fatal(err)}
 actual,err:=transportgeneration.ReadRollingInventory(&wire)
 if err!=nil{t.Fatal(err)}
 z,_:=json.Marshal(actual)
 if !bytes.Equal(x,z)||!bytes.HasPrefix(wire.Bytes(),[]byte("FIBAT001")){t.Fatal("wrong native wire identity")}
 if err:=DeliverRollingActiveClaimSession(ctx,source,claims,sourceID,nil,1<<20,1<<20,1<<20,1<<20,a);err!=nil{t.Fatal("durable ACK recovery",err)}
 if reserved!=settled{t.Fatal("unsettled receipt bytes")}
 for _,m:=range c.Members{
  for _,name:=range []string{"batch-"+m.BatchID+".manifest.json","batch-"+m.BatchID+".jsonl"}{
   if _,err:=os.Stat(filepath.Join(source,name));err!=nil{t.Fatal("original removed",err)}
  }
 }
 entries,err:=os.ReadDir(independentClaimDir(claims))
 if err!=nil||len(entries)!=3{t.Fatalf("unexpected active artifacts: %v %v",entries,err)}
 // Model interruption after moving the first manifest, before moving data.
 active:=independentClaimDir(claims)
 retired:=filepath.Join(active,rollingRetiredSource)
 if err:=os.Mkdir(retired,0700);err!=nil{t.Fatal(err)}
 name:="batch-"+c.Members[0].BatchID+".manifest.json"
 if err:=publishGenerationDirectory(filepath.Join(source,name),filepath.Join(retired,name));err!=nil{t.Fatal(err)}
 proof,err:=retire()
 if err!=nil||!proof.Retired||proof.GenerationID!=c.GenerationID{t.Fatalf("retirement recovery: %+v %v",proof,err)}
 completed:=filepath.Join(claims,rollingRetiredPrefix+c.GenerationID)
 for _,m:=range c.Members{
  for _,name:=range []string{"batch-"+m.BatchID+".manifest.json","batch-"+m.BatchID+".jsonl"}{
   if _,err:=os.Stat(filepath.Join(source,name));!os.IsNotExist(err){t.Fatal("original still visible",err)}
   if _,err:=os.Stat(filepath.Join(completed,rollingRetiredSource,name));err!=nil{t.Fatal("retired original lost",err)}
  }
 }
 again,err:=retire()
 if err!=nil||again!=proof{t.Fatalf("completed retry: %+v %v",again,err)}
 // An altered retained original cannot establish completed custody.
 dataName:="batch-"+c.Members[0].BatchID+".jsonl"
 if err:=os.WriteFile(filepath.Join(completed,rollingRetiredSource,dataName),[]byte("changed"),0600);err!=nil{t.Fatal(err)}
 if _,err:=retire();err==nil{t.Fatal("changed retired artifact accepted")}
 reclaim:=func()error{return ReclaimAcknowledgedRollingOriginals(ctx,lane,sourceID,c.GenerationID,1<<20,1<<20,1<<20)}
 if err:=reclaim();err==nil{t.Fatal("changed retired artifact authorized deletion")}
 manifestName:="batch-"+c.Members[0].BatchID+".manifest.json"
 if _,err:=os.Stat(filepath.Join(completed,rollingRetiredSource,manifestName));err!=nil{t.Fatal("valid manifest deleted despite corrupt data",err)}
 // Use a separate intact fixture for the successful and interrupted
 // deletion paths, rather than accepting replacement of corrupt bytes.


}

func TestNativeCheckpointCoverageAfterReclamation(t *testing.T){
 ctx:=context.Background()
 root:=t.TempDir()
 source:=filepath.Join(root,"producer","spool")
 claims:=filepath.Join(root,"claims")
 pool:=filepath.Join(root,"pool")
 for _,p:=range []string{claims,pool}{if err:=os.MkdirAll(p,0700);err!=nil{t.Fatal(err)}}
 w,err:=spool.NewWriter(source,10,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
 if err!=nil{t.Fatal(err)}
 if err:=w.Append("Fixture","scope",map[string]int{"i":1});err!=nil{t.Fatal(err)}
 if err:=w.Close();err!=nil{t.Fatal(err)}
 b:=w.FinalizedBatches()[0]
 member,err:=spool.ReleasedBatchReference(b.ManifestPath,b.ManifestSHA256,b.Manifest.DataSHA256,b.Manifest.RecordCount)
 if err!=nil{t.Fatal(err)}
 releaseClaimFixtures(t,source,[]spool.FinalizedBatch{b})
 const sourceID="iss-fs-01.iss.local"
 c,found,err:=NextIndependentClaim(ctx,source,claims,sourceID,1<<20)
 if err!=nil||!found{t.Fatal("claim",err)}
 key,cert:=testTransportGenerationSigningIdentity(t,sourceID)
 cfg:=GenerationSealConfig{SourceID:sourceID,BatchSigner:key,BatchSigningCertificate:cert,MaxCanonicalBytes:1<<20,MaxEncodedBytes:1<<20}
 a:=&IndependentWorkingAccounting{Reserve:func(n uint64)(func(uint64)error,error){return func(used uint64)error{return nil},nil},Poison:func()error{t.Fatal("unexpected poison");return nil}}
 signed,err:=PrepareRollingActiveClaimInventory(ctx,source,claims,cfg,1<<20,1<<20,1<<20,a)
 if err!=nil{t.Fatal(err)}
 coverage:=func()(PoolCheckpointCoverage,error){return VerifyPoolCheckpointCoverage(ctx,source,claims,pool,sourceID,[]spool.ReleasedBatch{member})}
 before,err:=coverage()
 if err!=nil||before.Complete||len(before.Missing)!=1||before.ProofSHA256!=""{t.Fatalf("inventory only coverage: %+v %v",before,err)}
 session,err:=transportgeneration.NewRollingSenderSession(signed)
 if err!=nil{t.Fatal(err)}
 reply,err:=session.Reply(0,transportgeneration.RollingReplyAlreadyRecorded,strings.Repeat("a",64))
 if err!=nil{t.Fatal(err)}
 var replies,wire bytes.Buffer
 if err:=transportgeneration.WriteRollingBatchReply(&replies,reply);err!=nil{t.Fatal(err)}
 if err:=DeliverRollingActiveClaimSession(ctx,source,claims,sourceID,rollingFixtureStream{&replies,&wire},1<<20,1<<20,1<<20,1<<20,a);err!=nil{t.Fatal(err)}
 lane:=IndependentPoolLane{ID:"fixture",Spool:source,ClaimRoot:claims}
 if _,err:=StageAcknowledgedRollingRetirement(ctx,lane,sourceID,c.GenerationID,1<<20,1<<20,1<<20);err!=nil{t.Fatal(err)}
 got,err:=coverage()
 if err!=nil||!got.Complete||got.Generations!=1||len(got.ProofSHA256)!=64{t.Fatalf("native coverage: %+v %v",got,err)}
 // An interrupted deletion leaves exact durable ACK and a surviving
 // original. Reclaim only the remaining reviewed payload.
 retired:=filepath.Join(claims,rollingRetiredPrefix+c.GenerationID,rollingRetiredSource)
 if err:=os.Remove(filepath.Join(retired,"batch-"+c.Members[0].BatchID+".manifest.json"));err!=nil{t.Fatal(err)}
 reclaim:=func()error{return ReclaimAcknowledgedRollingOriginals(ctx,lane,sourceID,c.GenerationID,1<<20,1<<20,1<<20)}
 if err:=reclaim();err!=nil{t.Fatal("resume reclaim",err)}
 if err:=reclaim();err!=nil{t.Fatal("reclaim replay",err)}
 if _,err:=os.Stat(retired);!os.IsNotExist(err){t.Fatal("retired payload remains",err)}
 after,err:=coverage()
 if err!=nil||!after.Complete||after.ProofSHA256!=got.ProofSHA256{t.Fatalf("native proof changed after reclaim: %+v %v",after,err)}
 bad:=member;bad.RecordCount++
 if _,err:=VerifyPoolCheckpointCoverage(ctx,source,claims,pool,sourceID,[]spool.ReleasedBatch{bad});err==nil{t.Fatal("changed checkpoint accepted")}
 // Native ACK removal must invalidate coverage even though the signed
 // inventory and closed namespace survive.
 if err:=os.Remove(filepath.Join(claims,rollingRetiredPrefix+c.GenerationID,rollingDeliveryName));err!=nil{t.Fatal(err)}
 if _,err:=coverage();err==nil{t.Fatal("missing native ACK authorized coverage")}
}
