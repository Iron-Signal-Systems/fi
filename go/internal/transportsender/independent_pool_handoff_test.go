// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package transportsender

import (
 "context"
 "io"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

func TestIndependentPoolHandoffReclaimsBeforeReceiverAcknowledgement(t *testing.T){
 ctx:=context.Background()
 root:=t.TempDir()
 source:=filepath.Join(root,"producer","spool")
 claims:=filepath.Join(root,"sender","claims")
 pool:=filepath.Join(root,"pool")
 for _,p:=range []string{claims,pool}{if err:=os.MkdirAll(p,0700);err!=nil{t.Fatal(err)}}
 w,err:=spool.NewWriter(source,1,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
 if err!=nil{t.Fatal(err)}
 for i:=0;i<2;i++{if err:=w.Append("Fixture","scope",map[string]int{"i":i});err!=nil{t.Fatal(err)}}
 if err:=w.Close();err!=nil{t.Fatal(err)}
 batches:=w.FinalizedBatches()
 releaseClaimFixtures(t,source,batches)
 const sourceID="iss-fs-01.iss.local"
 c,err:=BeginIndependentClaim(ctx,source,claims,sourceID,[]string{batches[0].ManifestPath,batches[1].ManifestPath},1<<20)
 if err!=nil{t.Fatal(err)}
 key,cert:=testTransportGenerationSigningIdentity(t,sourceID)
 g,err:=SealIndependentClaim(ctx,source,claims,GenerationSealConfig{SourceID:sourceID,BatchSigner:key,BatchSigningCertificate:cert,MaxCanonicalBytes:1<<20,MaxEncodedBytes:1<<20})
 if err!=nil{t.Fatal(err)}
 if _,err:=CommitIndependentPoolHandoff(ctx,source,claims,pool,sourceID);err==nil{t.Fatal("handoff without durable pool object")}
 for _,b:=range batches{if _,err:=spool.VerifyManifest(b.ManifestPath);err!=nil{t.Fatal("source lost before pool admission")}}
 staged,err:=StageIndependentPoolGeneration(ctx,claims,pool,sourceID,1<<20)
 if err!=nil{t.Fatal(err)}
 // A changed compressed payload must never authorize original retirement.
 original,err:=os.ReadFile(staged.Published.PayloadPath)
 if err!=nil{t.Fatal(err)}
 changed:=append([]byte(nil),original...);changed[len(changed)/2]^=0x80
 if err:=os.WriteFile(staged.Published.PayloadPath,changed,0600);err!=nil{t.Fatal(err)}
 if _,err:=CommitIndependentPoolHandoff(ctx,source,claims,pool,sourceID);err==nil{t.Fatal("corrupt pool payload accepted")}
 for _,b:=range batches{if _,err:=spool.VerifyManifest(b.ManifestPath);err!=nil{t.Fatal("source lost on corrupt pool")}}
 if err:=os.WriteFile(staged.Published.PayloadPath,original,0600);err!=nil{t.Fatal(err)}
 // Model a power failure after admission and one write-through move.
 transfer,err:=transportgeneration.WritePublishedGeneration(io.Discard,staged.Published)
 if err!=nil{t.Fatal(err)}
 digest,err:=independentClaimDigest(c)
 if err!=nil{t.Fatal(err)}
 dir:=independentClaimDir(claims)
 receipt:=independentPoolHandoff{Version:independentPoolHandoffVersion,ClaimSHA256:digest,Transfer:transfer}
 if err:=persistPoolHandoff(dir,poolHandoffName,receipt);err!=nil{t.Fatal(err)}
 retired:=filepath.Join(dir,"retired-source")
 if err:=os.Mkdir(retired,0700);err!=nil{t.Fatal(err)}
 if err:=publishGenerationDirectory(batches[0].ManifestPath,filepath.Join(retired,filepath.Base(batches[0].ManifestPath)));err!=nil{t.Fatal(err)}
 result,err:=CommitIndependentPoolHandoff(ctx,source,claims,pool,sourceID)
 if err!=nil{t.Fatal(err)}
 if exactTransportGenerationResult(t,result)!=exactTransportGenerationResult(t,g){t.Fatal("handoff changed wire identity")}
 for _,b:=range batches{
  for _,p:=range []string{b.ManifestPath,b.DataPath}{
   if _,err:=os.Stat(p);!os.IsNotExist(err){t.Fatal("original remains after pool handoff")}
  }
 }
 for _,name:=range []string{"snapshot","retired-source","acknowledgement.json"}{
  if _,err:=os.Stat(filepath.Join(dir,name));!os.IsNotExist(err){t.Fatalf("unexpected retained %s",name)}
 }
 if ok,err:=poolReceiptState(dir,poolSourceRetiredName,receipt);err!=nil||!ok{t.Fatalf("missing source retirement receipt: %v",err)}
 if _,err:=CommitIndependentPoolHandoff(ctx,source,claims,pool,sourceID);err!=nil{t.Fatalf("idempotent recovery failed: %v",err)}
}
