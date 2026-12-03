// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package transportsender

import (
 "context"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

func TestIndependentPoolCloseAllowsNextRolloverBeforeDelivery(t *testing.T){
 ctx:=context.Background()
 root:=t.TempDir()
 source:=filepath.Join(root,"producer","spool")
 claims:=filepath.Join(root,"sender","claims")
 pool:=filepath.Join(root,"pool")
 for _,p:=range []string{claims,pool}{if err:=os.MkdirAll(p,0700);err!=nil{t.Fatal(err)}}
 const sourceID="iss-fs-01.iss.local"
 key,cert:=testTransportGenerationSigningIdentity(t,sourceID)
 var queued []IndependentPoolWork
 for i:=0;i<2;i++{
  w,err:=spool.NewWriter(source,10,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
  if err!=nil{t.Fatal(err)}
  if err:=w.Append("Fixture","scope",map[string]int{"i":i});err!=nil{t.Fatal(err)}
  if err:=w.Close();err!=nil{t.Fatal(err)}
  b:=w.FinalizedBatches()[0]
  releaseClaimFixtures(t,source,[]spool.FinalizedBatch{b})
  c,found,err:=NextIndependentClaim(ctx,source,claims,sourceID,1<<20)
  if err!=nil||!found{t.Fatalf("rollover %d: %t %v",i,found,err)}
  g,err:=SealIndependentClaim(ctx,source,claims,GenerationSealConfig{SourceID:sourceID,BatchSigner:key,BatchSigningCertificate:cert,MaxCanonicalBytes:1<<20,MaxEncodedBytes:1<<20})
  if err!=nil{t.Fatal(err)}
  if _,err:=StageIndependentPoolGeneration(ctx,claims,pool,sourceID,1<<20);err!=nil{t.Fatal(err)}
  pending,err:=ListIndependentPoolWork(claims,sourceID)
  if err!=nil||len(pending)!=i{t.Fatalf("provisional generation became deliverable: %v",err)}
  if i==1{
   // Crash after durable original retirement and partial deletion of
   // the redundant local compressed copy. Close must resume.
   if _,err:=CommitIndependentPoolHandoff(ctx,source,claims,pool,sourceID);err!=nil{t.Fatal(err)}
   if err:=os.Remove(g.Published.PayloadPath);err!=nil{t.Fatal(err)}
  }
  closed,err:=CloseIndependentPoolClaim(ctx,source,claims,pool,sourceID)
  if err!=nil{t.Fatal(err)}
  if closed.GenerationID!=c.GenerationID{t.Fatal("closure changed generation ID")}
  if _,err:=os.Stat(independentClaimDir(claims));!os.IsNotExist(err){t.Fatal("active claim blocks next rollover")}
  if _,err:=os.Stat(b.DataPath);!os.IsNotExist(err){t.Fatal("original data retained after closure")}
  if _,err:=os.Stat(g.GenerationDir);!os.IsNotExist(err){t.Fatal("duplicate local compressed copy retained")}
  queued=append(queued,closed)
 }
 works,err:=ListIndependentPoolWork(claims,sourceID)
 if err!=nil||len(works)!=2{t.Fatalf("two queued generations: %v",err)}
 first:=queued[0]
 p,err:=transportgeneration.LoadSealedGeneration(filepath.Join(pool,"generation-"+first.GenerationID))
 if err!=nil{t.Fatal(err)}
 g:=TransportGeneration{GenerationID:first.GenerationID,GenerationDir:p.DirectoryPath,Published:p}
 if err:=ReclaimClosedPoolGeneration(ctx,pool,sourceID,first);err==nil{t.Fatal("reclaimed without ACK")}
 offer,err:=transportgeneration.OfferFromPublished(p)
 if err!=nil{t.Fatal(err)}
 decision,err:=transportgeneration.NewDecision(offer,true,"")
 if err!=nil{t.Fatal(err)}
 transfer:=exactTransportGenerationResult(t,g)
 ack,err:=transportgeneration.NewAcknowledgement(transportgeneration.AcknowledgementOutcomeRecorded,transfer)
 if err!=nil{t.Fatal(err)}
 if _,err:=DeliverClosedPoolGeneration(ctx,pool,sourceID,first,newScriptedGenerationStream(t,decision,nil));err==nil{t.Fatal("accepted missing ACK")}
 if _,err:=os.Stat(p.PayloadPath);err!=nil{t.Fatal("failed delivery discarded payload")}
 if _,err:=DeliverClosedPoolGeneration(ctx,pool,sourceID,first,newScriptedGenerationStream(t,decision,&ack));err!=nil{t.Fatal(err)}
 if err:=ReclaimClosedPoolGeneration(ctx,pool,sourceID,first);err!=nil{t.Fatal(err)}
 if _,err:=os.Stat(p.DirectoryPath);!os.IsNotExist(err){t.Fatal("acknowledged payload retained")}
 if _,err:=DeliverClosedPoolGeneration(ctx,pool,sourceID,first,nil);err!=nil{t.Fatal("ACK recovery: "+err.Error())}
 if err:=ReclaimClosedPoolGeneration(ctx,pool,sourceID,first);err!=nil{t.Fatal("reclaim replay: "+err.Error())}
 if _,err:=os.Stat(filepath.Join(pool,"generation-"+queued[1].GenerationID));err!=nil{t.Fatal("first ACK removed second generation")}
}
