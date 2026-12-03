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

func TestIndependentPoolCompressedPreparation(t *testing.T){
 ctx:=context.Background()
 root:=t.TempDir()
 source:=filepath.Join(root,"producer","spool")
 claims:=filepath.Join(root,"sender","claims")
 pool:=filepath.Join(root,"pool")
 for _,path:=range []string{claims,pool}{if err:=os.MkdirAll(path,0700);err!=nil{t.Fatal(err)}}
 const sourceID="iss-fs-01.iss.local"
 key,cert:=testTransportGenerationSigningIdentity(t,sourceID)
 for i:=0;i<2;i++{
  w,err:=spool.NewWriter(source,10,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
  if err!=nil{t.Fatal(err)}
  if err:=w.Append("Fixture","scope",map[string]int{"i":i});err!=nil{t.Fatal(err)}
  if err:=w.Close();err!=nil{t.Fatal(err)}
  batch:=w.FinalizedBatches()[0]
  releaseClaimFixtures(t,source,[]spool.FinalizedBatch{batch})
  // Separate claim roots stand in for the independent producer lanes.
  lane:=filepath.Join(claims,string(rune('a'+i)))
  if err:=os.Mkdir(lane,0700);err!=nil{t.Fatal(err)}
  c,err:=BeginIndependentClaim(ctx,source,lane,sourceID,[]string{batch.ManifestPath},1<<20)
  if err!=nil{t.Fatal(err)}
  g,err:=SealIndependentClaim(ctx,source,lane,GenerationSealConfig{SourceID:sourceID,BatchSigner:key,BatchSigningCertificate:cert,MaxCanonicalBytes:1<<20,MaxEncodedBytes:1<<20})
  if err!=nil{t.Fatal(err)}
  if _,err:=StageIndependentPoolGeneration(ctx,lane,pool,sourceID,1);!errors.Is(err,ErrIndependentPoolCapacity){t.Fatalf("reservation: %v",err)}
  staged,err:=StageIndependentPoolGeneration(ctx,lane,pool,sourceID,1<<20)
  if err!=nil{t.Fatal(err)}
  if staged.GenerationID!=c.GenerationID||exactTransportGenerationResult(t,g)!=exactTransportGenerationResult(t,staged){t.Fatal("pool transfer identity changed")}
  if _,err:=os.Stat(batch.DataPath);err!=nil{t.Fatal("preparation retired source")}
  again,err:=StageIndependentPoolGeneration(ctx,lane,pool,sourceID,1<<20)
  if err!=nil||again.GenerationDir!=staged.GenerationDir{t.Fatalf("pool replay: %v",err)}
  entries,err:=os.ReadDir(staged.GenerationDir)
  if err!=nil||len(entries)!=2{t.Fatal("pool contains nontransport artifacts")}
 }
 entries,err:=os.ReadDir(pool)
 if err!=nil||len(entries)!=2{t.Fatalf("multiple generations not retained: %v",err)}
}
