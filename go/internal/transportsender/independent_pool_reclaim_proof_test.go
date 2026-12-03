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

func TestAcknowledgedPoolReclamationProofRejectsForeignLaneAndArtifacts(t *testing.T){
 ctx:=context.Background()
 root:=t.TempDir()
 lane:=IndependentPoolLane{ID:"collector",Spool:filepath.Join(root,"producer","spool"),ClaimRoot:filepath.Join(root,"claims")}
 pool:=filepath.Join(root,"pool")
 for _,p:=range []string{lane.ClaimRoot,pool}{if err:=os.MkdirAll(p,0700);err!=nil{t.Fatal(err)}}
 const source="iss-fs-01.iss.local"
 w,err:=spool.NewWriter(lane.Spool,10,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
 if err!=nil{t.Fatal(err)}
 if err:=w.Append("Fixture","scope",map[string]int{"i":1});err!=nil{t.Fatal(err)}
 if err:=w.Close();err!=nil{t.Fatal(err)}
 releaseClaimFixtures(t,lane.Spool,w.FinalizedBatches())
 claim,found,err:=NextIndependentClaim(ctx,lane.Spool,lane.ClaimRoot,source,1<<20)
 if err!=nil||!found{t.Fatalf("claim: %v",err)}
 key,cert:=testTransportGenerationSigningIdentity(t,source)
 g,err:=SealIndependentClaim(ctx,lane.Spool,lane.ClaimRoot,GenerationSealConfig{SourceID:source,BatchSigner:key,BatchSigningCertificate:cert,MaxCanonicalBytes:1<<20,MaxEncodedBytes:1<<20})
 if err!=nil{t.Fatal(err)}
 size,err:=poolGenerationSize(g);if err!=nil{t.Fatal(err)}
 if _,err:=StageIndependentPoolGeneration(ctx,lane.ClaimRoot,pool,source,size);err!=nil{t.Fatal(err)}
 work,err:=CloseIndependentPoolClaim(ctx,lane.Spool,lane.ClaimRoot,pool,source)
 if err!=nil{t.Fatal(err)}
 if _,err:=InspectAcknowledgedPoolReclamation(ctx,pool,source,lane,claim.GenerationID);err==nil{t.Fatal("unacknowledged object admitted")}
 p,err:=transportgeneration.LoadSealedGeneration(filepath.Join(pool,"generation-"+work.GenerationID))
 if err!=nil{t.Fatal(err)}
 offer,err:=transportgeneration.OfferFromPublished(p);if err!=nil{t.Fatal(err)}
 decision,err:=transportgeneration.NewDecision(offer,true,"");if err!=nil{t.Fatal(err)}
 transfer:=exactTransportGenerationResult(t,TransportGeneration{GenerationID:work.GenerationID,GenerationDir:p.DirectoryPath,Published:p})
 ack,err:=transportgeneration.NewAcknowledgement(transportgeneration.AcknowledgementOutcomeRecorded,transfer);if err!=nil{t.Fatal(err)}
 if _,err:=DeliverClosedPoolGeneration(ctx,pool,source,work,newScriptedGenerationStream(t,decision,&ack));err!=nil{t.Fatal(err)}
 proof,err:=InspectAcknowledgedPoolReclamation(ctx,pool,source,lane,work.GenerationID)
 if err!=nil||!proof.Active||proof.Delivered||proof.Transfer!=transfer{t.Fatalf("active proof %+v %v",proof,err)}
 foreign:=lane
 foreign.Spool=filepath.Join(root,"other-spool")
 if err:=os.Mkdir(foreign.Spool,0700);err!=nil{t.Fatal(err)}
 if _,err:=InspectAcknowledgedPoolReclamation(ctx,pool,source,foreign,work.GenerationID);err==nil{t.Fatal("foreign lane admitted")}
 delivered:=filepath.Join(pool,poolDeliveredPrefix+work.GenerationID)
 if err:=os.Rename(p.DirectoryPath,delivered);err!=nil{t.Fatal(err)}
 if err:=os.Remove(filepath.Join(delivered,transportgeneration.SignedGenerationMetadataName));err!=nil{t.Fatal(err)}
 proof,err=InspectAcknowledgedPoolReclamation(ctx,pool,source,lane,work.GenerationID)
 if err!=nil||proof.Active||!proof.Delivered{t.Fatalf("partial tombstone %+v %v",proof,err)}
 extra:=filepath.Join(delivered,"foreign")
 if err:=os.WriteFile(extra,[]byte("retain"),0600);err!=nil{t.Fatal(err)}
 if _,err:=InspectAcknowledgedPoolReclamation(ctx,pool,source,lane,work.GenerationID);err==nil{t.Fatal("foreign artifact admitted")}
 if err:=os.Remove(extra);err!=nil{t.Fatal(err)}
 if err:=ReclaimClosedPoolGeneration(ctx,pool,source,work);err!=nil{t.Fatal(err)}
 proof,err=InspectAcknowledgedPoolReclamation(ctx,pool,source,lane,work.GenerationID)
 if err!=nil||proof.Active||proof.Delivered{t.Fatalf("absent proof %+v %v",proof,err)}
}
