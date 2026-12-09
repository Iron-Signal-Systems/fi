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
)

func TestRollingInventoryFromClaimExactMembership(t *testing.T){
    ctx:=context.Background()
    root:=t.TempDir()
    source:=filepath.Join(root,"producer","spool")
    claims:=filepath.Join(root,"sender","claims")
    if err:=os.MkdirAll(claims,0700);err!=nil{t.Fatal(err)}
    w,err:=spool.NewWriter(source,1,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
    if err!=nil{t.Fatal(err)}
    for i:=0;i<2;i++{if err:=w.Append("Fixture","scope",map[string]int{"i":i});err!=nil{t.Fatal(err)}}
    if err:=w.Close();err!=nil{t.Fatal(err)}
    batches:=w.FinalizedBatches()
    if len(batches)!=2{t.Fatalf("fixture expected two batches, got %d",len(batches))}
    releaseClaimFixtures(t,source,batches)
    const sourceID="iss-fs-01.iss.local"
    c,err:=BeginIndependentClaim(ctx,source,claims,sourceID,[]string{batches[1].ManifestPath,batches[0].ManifestPath},1<<20)
    if err!=nil{t.Fatal(err)}
    key,cert:=testTransportGenerationSigningIdentity(t,sourceID)
    g,err:=SealIndependentClaim(ctx,source,claims,GenerationSealConfig{SourceID:sourceID,BatchSigner:key,BatchSigningCertificate:cert,MaxCanonicalBytes:1<<20,MaxEncodedBytes:1<<20})
    if err!=nil{t.Fatal(err)}
    v,err:=rollingInventoryFromClaim(ctx,c,g.Published,1<<20,1<<20,1<<20)
    if err!=nil{t.Fatal(err)}
    if v.SourceID!=sourceID||v.EnvelopeID!=c.GenerationID||len(v.Batches)!=2{t.Fatal("inventory identity changed")}
    for i,b:=range v.Batches{
        m:=c.Members[i]
        if b.BatchID!=m.BatchID||b.DataBytes!=uint64(m.DataBytes)||b.DataSHA256!=m.DataSHA256||b.ManifestSHA256!=m.ManifestSHA256||b.ManifestBytes==0{t.Fatal("exact claim membership lost")}
        info,err:=os.Stat(filepath.Join(source,"batch-"+b.BatchID+".manifest.json"))
        if err!=nil||uint64(info.Size())!=b.ManifestBytes{t.Fatalf("manifest size mismatch: %v",err)}
    }
    if _,err:=rollingInventoryFromClaim(ctx,c,g.Published,1,1<<20,1<<20);err==nil{t.Fatal("oversized batch admitted")}
    if _,err:=rollingInventoryFromClaim(ctx,c,g.Published,1<<20,1,1<<20);err==nil{t.Fatal("oversized manifest admitted")}
    c.Members[0].ManifestSHA256=strings.Repeat("b",64)
    if _,err:=rollingInventoryFromClaim(ctx,c,g.Published,1<<20,1<<20,1<<20);err==nil{t.Fatal("changed membership admitted")}
    if _,err:=os.Stat(g.GenerationDir);err!=nil{t.Fatal("original sealed custody changed")}
}
