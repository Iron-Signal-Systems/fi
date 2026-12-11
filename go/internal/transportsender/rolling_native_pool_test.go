// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package transportsender

import (
 "bytes"
 "context"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

func TestStageRollingNativePool(t *testing.T){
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
 releaseClaimFixtures(t,source,w.FinalizedBatches())
 const sourceID="iss-fs-01.iss.local"
 c,found,err:=NextIndependentClaim(ctx,source,claims,sourceID,1<<20)
 if err!=nil||!found{t.Fatal("claim",err)}
 key,cert:=testTransportGenerationSigningIdentity(t,sourceID)
 a:=&IndependentWorkingAccounting{Reserve:func(n uint64)(func(uint64)error,error){return func(uint64)error{return nil},nil},Poison:func()error{t.Fatal("unexpected poison");return nil}}
 if _,err:=PrepareRollingActiveClaimInventory(ctx,source,claims,GenerationSealConfig{SourceID:sourceID,BatchSigner:key,BatchSigningCertificate:cert},1<<20,1<<20,1<<20,a);err!=nil{t.Fatal(err)}
 lane:=IndependentPoolLane{ID:"fixture",Spool:source,ClaimRoot:claims}
 var reserved,used uint64
 p:=&IndependentPoolAccounting{Reserve:func(n uint64)(func(uint64)error,error){reserved+=n;return func(actual uint64)error{used+=actual;return nil},nil},Poison:a.Poison,CreditReclamation:func(uint64)error{t.Fatal("unexpected credit");return nil}}
 denied:=*p
 denied.Reserve=func(uint64)(func(uint64)error,error){return nil,ErrIndependentPoolCapacity}
 stage:=func(a *IndependentPoolAccounting)error{return StageRollingNativePool(ctx,lane,pool,sourceID,1<<20,1<<20,1<<20,1<<20,a)}
 if err:=stage(&denied);err!=ErrIndependentPoolCapacity{t.Fatal("capacity denial",err)}
 final:=filepath.Join(pool,nativeFramePoolPrefix+c.GenerationID)
 if _,err:=os.Stat(final);!os.IsNotExist(err){t.Fatal("denied stage published payload")}
 if err:=stage(p);err!=nil{t.Fatal(err)}
 actual,err:=senderPrivateFootprint(final)
 if err!=nil||actual!=used||used==0||used>reserved{t.Fatal("pool accounting",actual,used,reserved,err)}
 before:=reserved
 if err:=stage(p);err!=nil||reserved!=before{t.Fatal("retry reallocated",err)}
 // Simulate a crash after the exact index was written but before the
 // final promotion. Recovery must not allocate or encode a second set.
 provisional:=filepath.Join(pool,".rolling-pool-stage-"+c.GenerationID)
 if err:=publishGenerationDirectory(final,provisional);err!=nil{t.Fatal(err)}
 indexPath:=filepath.Join(provisional,nativeFramePoolReceipt)
 indexRaw,err:=os.ReadFile(indexPath)
 if err!=nil{t.Fatal(err)}
 if err:=os.Remove(indexPath);err!=nil{t.Fatal(err)}
 if err:=stage(p);err==nil{t.Fatal("incomplete staging promoted")}
 if _,err:=os.Stat(final);!os.IsNotExist(err){t.Fatal("incomplete stage became visible",err)}
 if err:=os.WriteFile(indexPath,indexRaw,0600);err!=nil{t.Fatal(err)}
 if err:=stage(p);err!=nil||reserved!=before{t.Fatal("complete stage recovery reallocated",err)}
 if _,err:=os.Stat(provisional);!os.IsNotExist(err){t.Fatal("provisional remains after recovery",err)}
 frame:=filepath.Join(final,nativeFrameName(0))
 raw,err:=os.ReadFile(frame)
 if err!=nil||!strings.HasPrefix(string(raw),"FIBAT001"){t.Fatal("not a native wire frame",err)}
 original:=append([]byte(nil),raw...)
 raw[len(raw)/2]^=1
 if err:=os.WriteFile(frame,raw,0600);err!=nil{t.Fatal(err)}
 if err:=stage(p);err==nil{t.Fatal("corrupt staged frame accepted")}
 inv,err:=readRollingActiveInventory(independentClaimDir(claims))
 if err!=nil{t.Fatal(err)}
 session,err:=transportgeneration.NewRollingSenderSession(inv.Signed)
 if err!=nil{t.Fatal(err)}
 decision,err:=session.Reply(0,transportgeneration.RollingReplySend,"")
 if err!=nil{t.Fatal(err)}
 ack,err:=session.Reply(0,transportgeneration.RollingReplyRecorded,strings.Repeat("a",64))
 if err!=nil{t.Fatal(err)}
 var replies,wire bytes.Buffer
 if err:=transportgeneration.WriteRollingBatchReply(&replies,decision);err!=nil{t.Fatal(err)}
 if err:=transportgeneration.WriteRollingBatchReply(&replies,ack);err!=nil{t.Fatal(err)}
 replyBytes:=append([]byte(nil),replies.Bytes()...)
 deliver:=func(stream rollingFixtureStream)error{return DeliverStagedRollingNativePool(ctx,lane,pool,sourceID,stream,1<<20,1<<20,1<<20,1<<20,a)}
 if err:=deliver(rollingFixtureStream{bytes.NewReader(replyBytes),&wire});err==nil{t.Fatal("changed wire frame authorized ACK")}
 if _,err:=os.Stat(filepath.Join(independentClaimDir(claims),rollingDeliveryName));!os.IsNotExist(err){t.Fatal("corrupt transfer persisted ACK")}
 if err:=os.WriteFile(frame,original,0600);err!=nil{t.Fatal(err)}
 wire.Reset()
 if err:=deliver(rollingFixtureStream{bytes.NewReader(replyBytes[:len(replyBytes)-1]),&wire});err==nil{t.Fatal("truncated ACK accepted")}
 if _,err:=os.Stat(filepath.Join(independentClaimDir(claims),rollingDeliveryName));!os.IsNotExist(err){t.Fatal("truncated ACK persisted")}
 wire.Reset()
 if err:=deliver(rollingFixtureStream{bytes.NewReader(replyBytes),&wire});err!=nil{t.Fatal(err)}
 if _,err:=transportgeneration.ReadRollingInventory(&wire);err!=nil{t.Fatal(err)}
 if !bytes.Equal(wire.Bytes(),original){t.Fatal("wire delivery changed retained encoded bytes")}
 if err:=DeliverStagedRollingNativePool(ctx,lane,pool,sourceID,nil,1<<20,1<<20,1<<20,1<<20,a);err!=nil{t.Fatal("durable ACK recovery",err)}

 for _,m:=range c.Members{
  if _,err:=os.Stat(filepath.Join(source,"batch-"+m.BatchID+".jsonl"));err!=nil{t.Fatal("original lost",err)}
 }
}

func TestNativeOfflineHandoffAndDetachedDelivery(t *testing.T){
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
 releaseClaimFixtures(t,source,w.FinalizedBatches())
 const sourceID="iss-fs-01.iss.local"
 c,found,err:=NextIndependentClaim(ctx,source,claims,sourceID,1<<20)
 if err!=nil||!found{t.Fatal("claim",err)}
 key,cert:=testTransportGenerationSigningIdentity(t,sourceID)
 a:=&IndependentWorkingAccounting{Reserve:func(n uint64)(func(uint64)error,error){return func(uint64)error{return nil},nil},Poison:func()error{t.Fatal("unexpected poison");return nil}}
 signed,err:=PrepareRollingActiveClaimInventory(ctx,source,claims,GenerationSealConfig{SourceID:sourceID,BatchSigner:key,BatchSigningCertificate:cert},1<<20,1<<20,1<<20,a)
 if err!=nil{t.Fatal(err)}
 lane:=IndependentPoolLane{ID:"fixture",Spool:source,ClaimRoot:claims}
 handoff:=func()(IndependentPoolWork,error){return CloseRollingNativePoolClaim(ctx,lane,pool,sourceID,c.GenerationID,1<<20,1<<20,1<<20,1<<20,a)}
 if _,err:=handoff();err==nil{t.Fatal("missing pool authorized offline retirement")}
 p:=&IndependentPoolAccounting{Reserve:a.Reserve,Poison:a.Poison,CreditReclamation:func(uint64)error{t.Fatal("unexpected credit");return nil}}
 if err:=StageRollingNativePool(ctx,lane,pool,sourceID,1<<20,1<<20,1<<20,1<<20,p);err!=nil{t.Fatal(err)}
 work,err:=handoff()
 if err!=nil{t.Fatal(err)}
 if work.GenerationID!=c.GenerationID{t.Fatal("claim identity changed")}
 if _,err:=os.Stat(independentClaimDir(claims));!os.IsNotExist(err){t.Fatal("active lane not released",err)}
 closed:=filepath.Join(claims,nativeClosedPrefix+c.GenerationID)
 if _,err:=os.Stat(filepath.Join(closed,rollingDeliveryName));!os.IsNotExist(err){t.Fatal("offline handoff fabricated ACK",err)}
 for _,m:=range c.Members{
  for _,name:=range []string{"batch-"+m.BatchID+".manifest.json","batch-"+m.BatchID+".jsonl"}{
   if _,err:=os.Stat(filepath.Join(source,name));!os.IsNotExist(err){t.Fatal("source still visible",err)}
   if _,err:=os.Stat(filepath.Join(closed,rollingRetiredSource,name));err!=nil{t.Fatal("retired original lost",err)}
  }
 }
 if again,err:=handoff();err!=nil||again!=work{t.Fatal("handoff retry",err)}
 // Offline reclamation must fail closed if the retained frame is corrupt.
 frame:=filepath.Join(pool,nativeFramePoolPrefix+c.GenerationID,nativeFrameName(0))
 original,err:=os.ReadFile(frame)
 if err!=nil{t.Fatal(err)}
 changed:=append([]byte(nil),original...)
 changed[len(changed)/2]^=1
 if err:=os.WriteFile(frame,changed,0600);err!=nil{t.Fatal(err)}
 reclaim:=func()error{return ReclaimClosedNativeWorkingOriginals(ctx,lane,pool,sourceID,c.GenerationID)}
 if err:=reclaim();err==nil{t.Fatal("corrupt offline custody authorized working deletion")}
 if err:=os.WriteFile(frame,original,0600);err!=nil{t.Fatal(err)}
 if err:=reclaim();err!=nil{t.Fatal("offline working reclaim",err)}
 if err:=reclaim();err!=nil{t.Fatal("working reclaim replay",err)}
 if _,err:=os.Stat(filepath.Join(closed,rollingRetiredSource));!os.IsNotExist(err){t.Fatal("retired originals remain",err)}

 b:=w.FinalizedBatches()[0]
 member,err:=spool.ReleasedBatchReference(b.ManifestPath,b.ManifestSHA256,b.Manifest.DataSHA256,b.Manifest.RecordCount)
 if err!=nil{t.Fatal(err)}
 coverage:=func()(PoolCheckpointCoverage,error){return VerifyPoolCheckpointCoverage(ctx,source,claims,pool,sourceID,[]spool.ReleasedBatch{member})}
 before,err:=coverage()
 if err!=nil||!before.Complete||len(before.ProofSHA256)!=64{t.Fatal("offline coverage",before,err)}
 raw,err:=os.ReadFile(frame)
 if err!=nil{t.Fatal(err)}
 changed=append([]byte(nil),raw...);changed[len(changed)/2]^=1
 if err:=os.WriteFile(frame,changed,0600);err!=nil{t.Fatal(err)}
 if _,err:=coverage();err==nil{t.Fatal("corrupt offline custody accepted")}
 if err:=os.WriteFile(frame,raw,0600);err!=nil{t.Fatal(err)}

 ackPresent:=func()(bool,error){return NativeClosedAcknowledgementPresent(ctx,lane,pool,sourceID,c.GenerationID)}
 if got,err:=ackPresent();got||err!=nil{t.Fatal("offline acknowledgement state",got,err)}
 poolReclaim:=func()error{return ReclaimAcknowledgedNativePool(ctx,lane,pool,sourceID,c.GenerationID)}
 if err:=poolReclaim();err==nil{t.Fatal("offline pool reclaimed before ACK")}
 if _,err:=os.Stat(frame);err!=nil{t.Fatal("unacknowledged frame lost",err)}

 session,err:=transportgeneration.NewRollingSenderSession(signed)
 if err!=nil{t.Fatal(err)}
 reply,err:=session.Reply(0,transportgeneration.RollingReplyAlreadyRecorded,strings.Repeat("a",64))
 if err!=nil{t.Fatal(err)}
 var replies,wire bytes.Buffer
 if err:=transportgeneration.WriteRollingBatchReply(&replies,reply);err!=nil{t.Fatal(err)}
 if err:=DeliverClosedRollingNativePool(ctx,lane,pool,sourceID,work,rollingFixtureStream{&replies,&wire},1<<20,1<<20,1<<20,1<<20,a);err!=nil{t.Fatal(err)}
 if err:=DeliverClosedRollingNativePool(ctx,lane,pool,sourceID,work,nil,1<<20,1<<20,1<<20,1<<20,a);err!=nil{t.Fatal("closed ACK recovery",err)}
 if got,err:=ackPresent();!got||err!=nil{t.Fatal("complete acknowledgement state",got,err)}
 // Complete ACK still does not authorize unknown or changed artifacts.
 extra:=filepath.Join(filepath.Dir(frame),"unexpected")
 if err:=os.WriteFile(extra,[]byte("unexpected"),0600);err!=nil{t.Fatal(err)}
 if err:=poolReclaim();err==nil{t.Fatal("unknown artifact accepted")}
 if _,err:=os.Stat(frame);err!=nil{t.Fatal("frame removed during failed inspection",err)}
 if err:=os.Remove(extra);err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(frame,changed,0600);err!=nil{t.Fatal(err)}
 if err:=poolReclaim();err==nil{t.Fatal("changed frame accepted")}
 if err:=os.WriteFile(frame,raw,0600);err!=nil{t.Fatal(err)}
 if err:=poolReclaim();err!=nil{t.Fatal("native pool reclaim",err)}
 if err:=poolReclaim();err!=nil{t.Fatal("native pool reclaim replay",err)}
 if _,err:=os.Stat(filepath.Dir(frame));!os.IsNotExist(err){t.Fatal("pool remains",err)}
 after,err:=coverage()
 if err!=nil||!after.Complete||after.ProofSHA256!=before.ProofSHA256{t.Fatal("ACK coverage changed",after,err)}

}
