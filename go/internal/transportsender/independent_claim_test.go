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

func releaseClaimFixtures(t *testing.T,source string,batches []spool.FinalizedBatch){
 t.Helper()
 dir:=filepath.Join(filepath.Dir(source),"release")
 if err:=os.MkdirAll(dir,0700);err!=nil{t.Fatal(err)}
 members:=make([]spool.ReleasedBatch,0,len(batches))
 for _,b:=range batches{
  r,err:=spool.ReleasedBatchReference(b.ManifestPath,b.ManifestSHA256,b.Manifest.DataSHA256,b.Manifest.RecordCount)
  if err!=nil{t.Fatal(err)}
  members=append(members,r)
 }
 if err:=spool.PublishCheckpointRelease(dir,members);err!=nil{t.Fatal(err)}
}
func TestIndependentClaimStableAcrossInterruptedCopy(t *testing.T){
 root:=t.TempDir()
 source:=filepath.Join(root,"producer","spool")
 claimRoot:=filepath.Join(root,"sender","claims")
 if err:=os.MkdirAll(claimRoot,0700);err!=nil{t.Fatal(err)}
 w,err:=spool.NewWriter(source,1,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
 if err!=nil{t.Fatal(err)}
 for i:=0;i<2;i++{if err:=w.Append("Fixture","scope",map[string]int{"i":i});err!=nil{t.Fatal(err)}}
 if err:=w.Close();err!=nil{t.Fatal(err)}
 batches:=w.FinalizedBatches()
 if len(batches)!=2{t.Fatal("expected two independently finalized batches")}
 ctx:=context.Background()
 paths:=[]string{batches[0].ManifestPath,batches[1].ManifestPath}
 if err:=os.MkdirAll(filepath.Join(filepath.Dir(source),"release"),0700);err!=nil{t.Fatal(err)}
 if _,err:=BeginIndependentClaim(ctx,source,claimRoot,"test-source",paths,1<<20);err==nil{t.Fatal("uncommitted spool became sender eligible")}
 releaseClaimFixtures(t,source,batches)
 c,err:=BeginIndependentClaim(ctx,source,claimRoot,"test-source",paths,1<<20)
 if err!=nil{t.Fatal(err)}
 // Simulate an interruption with untrusted private work; the durable
 // intent must survive and the incomplete bytes must remain private.
 failed:=filepath.Join(independentClaimDir(claimRoot),".snapshot-attempt-fixture")
 if err:=os.Mkdir(failed,0700);err!=nil{t.Fatal(err)}
 partial:=filepath.Join(failed,"partial")
 if err:=os.WriteFile(partial,[]byte("interrupted"),0600);err!=nil{t.Fatal(err)}
 same,err:=BeginIndependentClaim(ctx,source,claimRoot,"test-source",paths[:1],1<<20)
 if err!=nil||same.GenerationID!=c.GenerationID||len(same.Members)!=2{t.Fatalf("claim membership changed: %+v %v",same,err)}
 got,snapshot,err:=RecoverIndependentClaimSnapshot(ctx,source,claimRoot,"test-source")
 if err!=nil||got.GenerationID!=c.GenerationID{t.Fatalf("recover exact claim: %v",err)}
 if err:=verifyIndependentClaimSnapshot(snapshot,c);err!=nil{t.Fatal(err)}
 if _,err:=os.Stat(partial);err!=nil{t.Fatal("interrupted bytes not retained")}
 for _,b:=range batches{if _,err:=spool.VerifyManifest(b.ManifestPath);err!=nil{t.Fatal("producer source mutated")}}
 if _,_,err:=RecoverIndependentClaimSnapshot(ctx,source,claimRoot,"other-source");err==nil{t.Fatal("foreign source resumed claim")}
 // A corrupted sender snapshot must not be accepted, even if the
 // original source remains available.
 if err:=os.WriteFile(filepath.Join(snapshot,batches[0].Manifest.DataFile),[]byte("corrupt\n"),0600);err!=nil{t.Fatal(err)}
 if _,_,err:=RecoverIndependentClaimSnapshot(ctx,source,claimRoot,"test-source");err==nil{t.Fatal("changed snapshot accepted")}
}
func TestIndependentClaimRefusesChangedOriginal(t *testing.T){
 root:=t.TempDir()
 source:=filepath.Join(root,"producer","spool")
 claimRoot:=filepath.Join(root,"sender","claims")
 if err:=os.MkdirAll(claimRoot,0700);err!=nil{t.Fatal(err)}
 w,err:=spool.NewWriter(source,10,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
 if err!=nil{t.Fatal(err)}
 if err:=w.Append("Fixture","scope",map[string]int{"i":1});err!=nil{t.Fatal(err)}
 if err:=w.Close();err!=nil{t.Fatal(err)}
 b:=w.FinalizedBatches()[0]
 releaseClaimFixtures(t,source,[]spool.FinalizedBatch{b})
 ctx:=context.Background()
 foreign:=filepath.Join(root,"foreign")
 if err:=os.Mkdir(foreign,0700);err!=nil{t.Fatal(err)}
 manifestBytes,err:=os.ReadFile(b.ManifestPath)
 if err!=nil{t.Fatal(err)}
 foreignManifest:=filepath.Join(foreign,filepath.Base(b.ManifestPath))
 if err:=os.WriteFile(foreignManifest,manifestBytes,0600);err!=nil{t.Fatal(err)}
 if _,err:=BeginIndependentClaim(ctx,source,claimRoot,"test-source",[]string{foreignManifest},1<<20);err==nil{t.Fatal("foreign physical directory accepted")}
 if _,err:=BeginIndependentClaim(ctx,source,claimRoot,"test-source",[]string{b.ManifestPath,b.ManifestPath},1<<20);err==nil{t.Fatal("duplicate claim member accepted")}
 if _,err:=BeginIndependentClaim(ctx,source,claimRoot,"test-source",[]string{b.ManifestPath},1<<20);err!=nil{t.Fatal(err)}
 f,err:=os.OpenFile(b.ManifestPath,os.O_APPEND|os.O_WRONLY,0600)
 if err!=nil{t.Fatal(err)}
 if _,err:=f.WriteString(" ");err!=nil{t.Fatal(err)}
 if err:=f.Close();err!=nil{t.Fatal(err)}
 if _,_,err:=RecoverIndependentClaimSnapshot(ctx,source,claimRoot,"test-source");err==nil{t.Fatal("changed original manifest accepted")}
 if _,err:=os.Stat(filepath.Join(independentClaimDir(claimRoot),"snapshot"));!os.IsNotExist(err){t.Fatal("unverified snapshot published")}
}
