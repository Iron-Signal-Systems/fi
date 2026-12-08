// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import(
 "bytes"
 "context"
 "io"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

func TestClosedPoolRecoverySessionPartialAcknowledgementAndReplay(t *testing.T){
 ctx:=context.Background()
 root:=t.TempDir()
 lane:=IndependentPoolLane{ID:"collector",Spool:filepath.Join(root,"spool"),ClaimRoot:filepath.Join(root,"claims")}
 pool:=filepath.Join(root,"pool")
 for _,p:=range []string{lane.ClaimRoot,pool}{if err:=os.MkdirAll(p,0700);err!=nil{t.Fatal(err)}}
 const sourceID="iss-fs-01.iss.local"
 key,cert:=testTransportGenerationSigningIdentity(t,sourceID)
 capacity,err:=NewPoolReservation(pool,8<<20);if err!=nil{t.Fatal(err)}
 cfg:=IndependentPoolSchedule{Pool:pool,SourceID:sourceID,MaxGenerationBytes:1<<20,
 Seal:func(ctx context.Context,l IndependentPoolLane)(TransportGeneration,error){
  return SealIndependentClaim(ctx,l.Spool,l.ClaimRoot,GenerationSealConfig{SourceID:sourceID,BatchSigner:key,BatchSigningCertificate:cert,MaxCanonicalBytes:1<<20,MaxEncodedBytes:1<<20})
 }}
 for i:=0;i<3;i++{
  w,err:=spool.NewWriter(lane.Spool,10,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
  if err!=nil{t.Fatal(err)}
  if err:=w.Append("Fixture","scope",map[string]int{"i":i});err!=nil{t.Fatal(err)}
  if err:=w.Close();err!=nil{t.Fatal(err)}
  releaseClaimFixtures(t,lane.Spool,w.FinalizedBatches())
  if err:=rolloverIndependentPoolLane(ctx,cfg,lane,capacity);err!=nil{t.Fatal(err)}
 }
 works,err:=ListIndependentPoolWork(lane.ClaimRoot,sourceID)
 if err!=nil||len(works)!=3{t.Fatal(works,err)}
 offer:=transportgeneration.RecoverySessionOffer{Version:transportgeneration.RecoverySessionVersion,SourceID:sourceID}
 var transfers []transportgeneration.TransferResult
 for _,w:=range works{
  p,err:=transportgeneration.LoadSealedGeneration(filepath.Join(pool,"generation-"+w.GenerationID))
  if err!=nil{t.Fatal(err)}
  m,err:=transportgeneration.OfferFromPublished(p);if err!=nil{t.Fatal(err)}
  offer.Members=append(offer.Members,m)
  v,err:=ExactPoolTransfer(pool,sourceID,w);if err!=nil{t.Fatal(err)}
  transfers=append(transfers,v)
 }
 scripted:=func(start,end,ackEnd int)*scriptedGenerationStream{
  t.Helper()
  var responses bytes.Buffer
  o:=offer;o.Members=offer.Members[start:end]
  d,err:=transportgeneration.SelectRecoverySessionPrefix(o,32,1<<40,1<<40)
  if err!=nil{t.Fatal(err)}
  if err:=transportgeneration.WriteRecoverySessionDecision(&responses,d);err!=nil{t.Fatal(err)}
  for i:=start;i<end;i++{
   decision,err:=transportgeneration.NewDecision(offer.Members[i],true,"");if err!=nil{t.Fatal(err)}
   if err:=transportgeneration.WriteDecision(&responses,decision);err!=nil{t.Fatal(err)}
   if i>=ackEnd{break}
   ack,err:=transportgeneration.NewAcknowledgement(transportgeneration.AcknowledgementOutcomeRecorded,transfers[i]);if err!=nil{t.Fatal(err)}
   if err:=transportgeneration.WriteAcknowledgement(&responses,ack);err!=nil{t.Fatal(err)}
  }
  return &scriptedGenerationStream{reader:bytes.NewReader(responses.Bytes())}
 }
 assertWire:=func(stream *scriptedGenerationStream,start,end,sent int){
  t.Helper()
  o,err:=transportgeneration.ReadRecoverySessionOffer(&stream.writer)
  if err!=nil||len(o.Members)!=end-start{t.Fatal(o,err)}
  for i:=start;i<end;i++{if o.Members[i-start]!=offer.Members[i]{t.Fatal("session changed original membership")}}
  for i:=start;i<sent;i++{
   m,err:=transportgeneration.ReadOffer(&stream.writer)
   if err!=nil||m!=offer.Members[i]{t.Fatal("changed member offer",err)}
   if _,err:=io.CopyN(io.Discard,&stream.writer,int64(transfers[i].TransferBytes));err!=nil{t.Fatal(err)}
  }
  if stream.writer.Len()!=0{t.Fatal("unexpected trailing generation transfer")}
 }
 stream:=scripted(0,3,1)
 r,err:=DeliverClosedPoolRecoverySession(ctx,pool,sourceID,works,stream,nil)
 if err==nil||r.Accepted!=3||len(r.Completed)!=1||r.Completed[0]!=works[0]{t.Fatal(r,err)}
 assertWire(stream,0,3,2)
 for i,w:=range works{
  acked,err:=poolWorkHasAcknowledgement(w,sourceID)
  if err!=nil||acked!=(i==0){t.Fatal(i,acked,err)}
 }
 if err:=ReclaimClosedPoolGeneration(ctx,pool,sourceID,works[0]);err!=nil{t.Fatal(err)}
 if err:=ReclaimClosedPoolGeneration(ctx,pool,sourceID,works[1]);err==nil{t.Fatal("unacknowledged generation reclaimed")}
 stream=scripted(1,3,3)
 r,err=DeliverClosedPoolRecoverySession(ctx,pool,sourceID,works[1:],stream,nil)
 if err!=nil||len(r.Completed)!=2||r.Completed[0]!=works[1]||r.Completed[1]!=works[2]{t.Fatal(r,err)}
 assertWire(stream,1,3,3)
 for _,w:=range works[1:]{if err:=ReclaimClosedPoolGeneration(ctx,pool,sourceID,w);err!=nil{t.Fatal(err)}}
}


func TestRecoveryCompletionRequiresExactDurablePrefix(t *testing.T){
 offered:=[]IndependentPoolWork{{ClaimRoot:"lane",GenerationID:"a"},{ClaimRoot:"lane",GenerationID:"b"},{ClaimRoot:"lane",GenerationID:"c"}}
 failed:=io.ErrUnexpectedEOF
 cases:=[]struct{r RecoverySessionResult;err error;ok bool}{
  {RecoverySessionResult{},failed,true},
  {RecoverySessionResult{Offered:3,Accepted:3,Completed:offered[:1]},failed,true},
  {RecoverySessionResult{Offered:3,Accepted:2,Completed:offered[:2]},nil,true},
  {RecoverySessionResult{Offered:3,Rejected:true},nil,true},
  {RecoverySessionResult{Offered:3,Accepted:3,Completed:offered[:1]},nil,false},
  {RecoverySessionResult{Offered:3,Accepted:2,Completed:offered[1:]},nil,false},
  {RecoverySessionResult{Offered:3,Accepted:2,Completed:offered},nil,false},
  {RecoverySessionResult{Offered:3,Accepted:1,Completed:offered[:1]},nil,false},
  {RecoverySessionResult{Offered:3,Accepted:2,Rejected:true},nil,false},
 }
 for i,c:=range cases{if err:=validateRecoveryCompletion(offered,c.r,c.err);(err==nil)!=c.ok{t.Fatal(i,err)}}
}
