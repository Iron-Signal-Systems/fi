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

func TestIndependentClaimSignedDeliveryRetainsSourceAndRecoversAcknowledgement(t *testing.T){
 ctx:=context.Background()
 root:=t.TempDir()
 source:=filepath.Join(root,"producer","spool")
 claims:=filepath.Join(root,"sender","claims")
 if err:=os.MkdirAll(claims,0700);err!=nil{t.Fatal(err)}
 w,err:=spool.NewWriter(source,10,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
 if err!=nil{t.Fatal(err)}
 if err:=w.Append("Fixture","scope",map[string]int{"i":1});err!=nil{t.Fatal(err)}
 if err:=w.Close();err!=nil{t.Fatal(err)}
 batch:=w.FinalizedBatches()[0]
 releaseClaimFixtures(t,source,[]spool.FinalizedBatch{batch})
 const sourceID="iss-fs-01.iss.local"
 c,err:=BeginIndependentClaim(ctx,source,claims,sourceID,[]string{batch.ManifestPath},1<<20)
 if err!=nil{t.Fatal(err)}
 key,cert:=testTransportGenerationSigningIdentity(t,sourceID)
 g,err:=SealIndependentClaim(ctx,source,claims,GenerationSealConfig{
  SourceID:sourceID,BatchSigner:key,BatchSigningCertificate:cert,MaxCanonicalBytes:1<<20,MaxEncodedBytes:1<<20,
 })
 if err!=nil{t.Fatal(err)}
 if g.GenerationID!=c.GenerationID{t.Fatal("claim identity changed")}
 offer,err:=transportgeneration.OfferFromPublished(g.Published)
 if err!=nil{t.Fatal(err)}
 decision,err:=transportgeneration.NewDecision(offer,true,"")
 if err!=nil{t.Fatal(err)}
 transfer:=exactTransportGenerationResult(t,g)
 ack,err:=transportgeneration.NewAcknowledgement(transportgeneration.AcknowledgementOutcomeRecorded,transfer)
 if err!=nil{t.Fatal(err)}
 if _,err:=DeliverIndependentClaim(ctx,claims,g,newScriptedGenerationStream(t,decision,nil));err==nil{t.Fatal("missing acknowledgement accepted")}
 if _,err:=os.Stat(filepath.Join(independentClaimDir(claims),"acknowledgement.json"));!os.IsNotExist(err){t.Fatal("receipt without acknowledgement")}
 if _,err:=CompleteIndependentClaim(ctx,source,claims,sourceID);err==nil{t.Fatal("retirement without acknowledgement authorized")}
 result,err:=DeliverIndependentClaim(ctx,claims,g,newScriptedGenerationStream(t,decision,&ack))
 if err!=nil{t.Fatal(err)}
 if result.Transfer!=transfer{t.Fatal("wrong exact transfer")}
 // A restart can recover the receipt without opening another connection.
 recovered,err:=DeliverIndependentClaim(ctx,claims,g,nil)
 if err!=nil||recovered.Transfer!=transfer{t.Fatalf("acknowledgement recovery: %v",err)}
 if _,err:=spool.VerifyManifest(batch.ManifestPath);err!=nil{t.Fatal("source retired prematurely")}
 if _,err:=os.Stat(g.GenerationDir);err!=nil{t.Fatal("sealed custody retired prematurely")}
 // Simulate a crash after retiring the exact manifest but before moving data.
 // Replay must finish the original claim, not construct a new generation.
 retired:=filepath.Join(independentClaimDir(claims),"retired-source")
 if err:=os.Mkdir(retired,0700);err!=nil{t.Fatal(err)}
 if err:=publishGenerationDirectory(batch.ManifestPath,filepath.Join(retired,filepath.Base(batch.ManifestPath)));err!=nil{t.Fatal(err)}
 resumed,err:=ResumeAcknowledgedIndependentClaim(ctx,source,claims,sourceID)
 if err!=nil||!resumed{t.Fatalf("resume durable acknowledgement: %t %v",resumed,err)}
 completed:=filepath.Join(claims,"completed-"+c.GenerationID)
 if resumed,err:=ResumeAcknowledgedIndependentClaim(ctx,source,claims,sourceID);err!=nil||resumed{t.Fatalf("completed claim resumed twice: %t %v",resumed,err)}
 if _,err:=os.Stat(batch.DataPath);!os.IsNotExist(err){t.Fatal("producer data still visible after verified retirement")}
 if _,err:=os.Stat(independentClaimDir(claims));!os.IsNotExist(err){t.Fatal("completed claim still active")}
 if _,err:=os.Stat(filepath.Join(completed,"retired-source",batch.Manifest.DataFile));err!=nil{t.Fatal("retired original not preserved")}
 if _,err:=readIndependentDelivery(completed,c);err!=nil{t.Fatal("completed acknowledgement missing")}
}
