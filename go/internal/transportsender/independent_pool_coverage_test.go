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

func TestPoolCheckpointCoverageAcrossRolloversWithoutACK(t *testing.T){
 ctx:=context.Background()
 root:=t.TempDir()
 source:=filepath.Join(root,"producer","spool")
 claims:=filepath.Join(root,"claims")
 pool:=filepath.Join(root,"pool")
 for _,p:=range []string{claims,pool}{if err:=os.MkdirAll(p,0700);err!=nil{t.Fatal(err)}}
 const sourceID="iss-fs-01.iss.local"
 key,cert:=testTransportGenerationSigningIdentity(t,sourceID)
 var members []spool.ReleasedBatch
 var work []IndependentPoolWork
 for i:=0;i<2;i++{
  w,err:=spool.NewWriter(source,10,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
  if err!=nil{t.Fatal(err)}
  if err:=w.Append("Fixture","scope",map[string]int{"i":i});err!=nil{t.Fatal(err)}
  if err:=w.Close();err!=nil{t.Fatal(err)}
  b:=w.FinalizedBatches()[0]
  m,err:=spool.ReleasedBatchReference(b.ManifestPath,b.ManifestSHA256,b.Manifest.DataSHA256,b.Manifest.RecordCount)
  if err!=nil{t.Fatal(err)}
  members=append(members,m)
  releaseClaimFixtures(t,source,[]spool.FinalizedBatch{b})
  _,found,err:=NextIndependentClaim(ctx,source,claims,sourceID,1<<20)
  if err!=nil||!found{t.Fatalf("claim: %v",err)}
  if _,err:=SealIndependentClaim(ctx,source,claims,GenerationSealConfig{SourceID:sourceID,BatchSigner:key,BatchSigningCertificate:cert,MaxCanonicalBytes:1<<20,MaxEncodedBytes:1<<20});err!=nil{t.Fatal(err)}
  if _,err:=StageIndependentPoolGeneration(ctx,claims,pool,sourceID,1<<20);err!=nil{t.Fatal(err)}
  before,err:=VerifyPoolCheckpointCoverage(ctx,source,claims,pool,sourceID,members)
  if err!=nil||before.Complete||before.ProofSHA256!=""||len(before.Missing)!=1||before.Missing[0]!=m{t.Fatalf("staged but unclosed claim authorized coverage: %+v %v",before,err)}
  closed,err:=CloseIndependentPoolClaim(ctx,source,claims,pool,sourceID)
  if err!=nil{t.Fatal(err)}
  work=append(work,closed)
 }
 got,err:=VerifyPoolCheckpointCoverage(ctx,source,claims,pool,sourceID,members)
 if err!=nil||!got.Complete||got.Generations!=2||len(got.ProofSHA256)!=64{t.Fatalf("coverage: %+v %v",got,err)}
 proof:=got.ProofSHA256
 reversed,err:=VerifyPoolCheckpointCoverage(ctx,source,claims,pool,sourceID,[]spool.ReleasedBatch{members[1],members[0]})
 if err!=nil||reversed.ProofSHA256!=proof{t.Fatal("coverage digest depends on request order",err)}
 bad:=append([]spool.ReleasedBatch(nil),members...);bad[0].RecordCount++
 if _,err:=VerifyPoolCheckpointCoverage(ctx,source,claims,pool,sourceID,bad);err==nil{t.Fatal("changed checkpoint accepted")}
 if _,err:=VerifyPoolCheckpointCoverage(ctx,source,claims,pool,sourceID,[]spool.ReleasedBatch{members[0],members[0]});err==nil{t.Fatal("duplicate checkpoint accepted")}
 p,err:=transportgeneration.LoadSealedGeneration(filepath.Join(pool,"generation-"+work[0].GenerationID))
 if err!=nil{t.Fatal(err)}
 original,err:=os.ReadFile(p.PayloadPath)
 if err!=nil{t.Fatal(err)}
 corrupt:=append([]byte(nil),original...);corrupt[len(corrupt)/2]^=0x80
 if err:=os.WriteFile(p.PayloadPath,corrupt,0600);err!=nil{t.Fatal(err)}
 if _,err:=VerifyPoolCheckpointCoverage(ctx,source,claims,pool,sourceID,members);err==nil{t.Fatal("corrupt compressed custody authorized coverage")}
 if err:=os.WriteFile(p.PayloadPath,original,0600);err!=nil{t.Fatal(err)}
 offer,err:=transportgeneration.OfferFromPublished(p)
 if err!=nil{t.Fatal(err)}
 decision,err:=transportgeneration.NewDecision(offer,true,"")
 if err!=nil{t.Fatal(err)}
 transfer:=exactTransportGenerationResult(t,TransportGeneration{GenerationID:work[0].GenerationID,GenerationDir:p.DirectoryPath,Published:p})
 ack,err:=transportgeneration.NewAcknowledgement(transportgeneration.AcknowledgementOutcomeRecorded,transfer)
 if err!=nil{t.Fatal(err)}
 if _,err:=DeliverClosedPoolGeneration(ctx,pool,sourceID,work[0],newScriptedGenerationStream(t,decision,&ack));err!=nil{t.Fatal(err)}
 lane:=IndependentPoolLane{ID:"fixture",Spool:source,ClaimRoot:claims}
 if _,_,err:=RedundantClosedPoolHandoff(ctx,pool,sourceID,lane,work[0].GenerationID);err==nil{t.Fatal("compaction allowed before payload removal")}
 if err:=ReclaimClosedPoolGeneration(ctx,pool,sourceID,work[0]);err!=nil{t.Fatal(err)}
 sha,size,err:=RedundantClosedPoolHandoff(ctx,pool,sourceID,lane,work[0].GenerationID)
 if err!=nil||len(sha)!=64||size==0{t.Fatal("missing exact duplicate footprint",sha,size,err)}
 dir,err:=poolWorkDir(work[0]);if err!=nil{t.Fatal(err)}
 if err:=os.Remove(filepath.Join(dir,poolHandoffName));err!=nil{t.Fatal(err)}
 if sha,size,err:=RedundantClosedPoolHandoff(ctx,pool,sourceID,lane,work[0].GenerationID);err!=nil||sha!=""||size!=0{t.Fatal("compaction replay not idempotent",err)}
 other,err:=poolWorkDir(work[1]);if err!=nil{t.Fatal(err)}
 raw,err:=os.ReadFile(filepath.Join(other,poolHandoffName));if err!=nil{t.Fatal(err)}
 if err:=os.Remove(filepath.Join(other,poolHandoffName));err!=nil{t.Fatal(err)}
 if _,_,_,err:=verifyClosedPoolWork(work[1],sourceID);err==nil{t.Fatal("missing handoff without ACK accepted")}
 if err:=os.WriteFile(filepath.Join(other,poolHandoffName),raw,0600);err!=nil{t.Fatal(err)}
 got,err=VerifyPoolCheckpointCoverage(ctx,source,claims,pool,sourceID,members)
 if err!=nil||!got.Complete||got.Generations!=2||got.ProofSHA256!=proof{t.Fatalf("ACK plus pending compressed coverage: %+v %v",got,err)}
}

func TestCoverageDuringConcurrentAcknowledgedRetirement(t *testing.T){
 missing:=os.ErrNotExist
 badACK:=errors.New("invalid ACK")
 for _,tc:=range []struct{name string;after bool;afterErr,errorWant error}{
  {"exact ACK published during payload removal",true,nil,nil},
  {"no ACK and missing payload",false,nil,missing},
  {"invalid ACK after removal",false,badACK,badACK},
 }{
  t.Run(tc.name,func(t *testing.T){
   reads:=0
   err:=verifyCoverageDuringDelivery(context.Background(),func()(bool,error){
    reads++
    if reads==1{return false,nil}
    return tc.after,tc.afterErr
   },func()error{return missing})
   if !errors.Is(err,tc.errorWant)||reads!=2{t.Fatalf("coverage result %v reads=%d",err,reads)}
  })
 }
 ctx,cancel:=context.WithCancel(context.Background())
 defer cancel()
 reads:=0
 err:=verifyCoverageDuringDelivery(ctx,func()(bool,error){reads++;return reads>1,nil},func()error{cancel();return missing})
 if !errors.Is(err,context.Canceled)||reads!=1{t.Fatal("cancelled coverage accepted",err)}
}


func TestCheckpointCoverageAcrossWorkingAndSpillover(t *testing.T){
 ctx:=context.Background()
 root:=t.TempDir()
 pool:=filepath.Join(root,"pool")
 // Production placement admits an existing pool before any claim is staged.
 if err:=os.MkdirAll(pool,0700);err!=nil{t.Fatal(err)}
 primary:=IndependentPoolLane{Spool:filepath.Join(root,"primary","spool"),ClaimRoot:filepath.Join(root,"primary","claims")}
 alt:=IndependentPoolLane{Spool:filepath.Join(pool,".fi-spillover","g-usn","spool"),ClaimRoot:filepath.Join(pool,".fi-spillover","g-usn","generation-raw")}
 routes:=[]IndependentPoolLane{primary,alt}
 const sourceID="iss-fs-01.iss.local"
 key,cert:=testTransportGenerationSigningIdentity(t,sourceID)
 var members []spool.ReleasedBatch
 for i,r:=range routes{
  if err:=os.MkdirAll(r.ClaimRoot,0700);err!=nil{t.Fatal(err)}
  w,err:=spool.NewWriter(r.Spool,10,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
  if err!=nil{t.Fatal(err)}
  if err:=w.Append("Fixture","scope",map[string]int{"i":i});err!=nil{t.Fatal(err)}
  if err:=w.Close();err!=nil{t.Fatal(err)}
  b:=w.FinalizedBatches()[0]
  m,err:=spool.ReleasedBatchReference(b.ManifestPath,b.ManifestSHA256,b.Manifest.DataSHA256,b.Manifest.RecordCount)
  if err!=nil{t.Fatal(err)}
  members=append(members,m)
  releaseClaimFixtures(t,primary.Spool,[]spool.FinalizedBatch{b})
  c,found,err:=nextIndependentClaimFrom(ctx,r.Spool,r.ClaimRoot,primary.Spool,sourceID,1<<20,nil,nil)
  if err!=nil||!found||len(c.Members)!=1{t.Fatal("claim failed",err)}
  if _,err:=SealIndependentClaim(ctx,r.Spool,r.ClaimRoot,GenerationSealConfig{SourceID:sourceID,BatchSigner:key,BatchSigningCertificate:cert,MaxCanonicalBytes:1<<20,MaxEncodedBytes:1<<20});err!=nil{t.Fatal(err)}
  if _,err:=StageIndependentPoolGeneration(ctx,r.ClaimRoot,pool,sourceID,1<<20);err!=nil{t.Fatal(err)}
  if _,err:=CloseIndependentPoolClaim(ctx,r.Spool,r.ClaimRoot,pool,sourceID);err!=nil{t.Fatal(err)}
 }
 partial,err:=VerifyPoolCheckpointCoverage(ctx,primary.Spool,primary.ClaimRoot,pool,sourceID,members)
 if err!=nil||partial.Complete||len(partial.Missing)!=1{t.Fatal("working-only proof accepted incomplete checkpoint",err)}
 full,err:=VerifyPoolCheckpointCoverageRoutes(ctx,routes,pool,sourceID,members)
 if err!=nil||!full.Complete||full.Generations!=2||len(full.ProofSHA256)!=64{t.Fatal("mixed physical coverage failed",full,err)}
 reversed,err:=VerifyPoolCheckpointCoverageRoutes(ctx,[]IndependentPoolLane{alt,primary},pool,sourceID,members)
 if err!=nil||reversed.ProofSHA256!=full.ProofSHA256{t.Fatal("route order changed evidence digest",err)}
 if _,err:=VerifyPoolCheckpointCoverageRoutes(ctx,[]IndependentPoolLane{primary,primary},pool,sourceID,members);err==nil{t.Fatal("duplicate route accepted")}
}
