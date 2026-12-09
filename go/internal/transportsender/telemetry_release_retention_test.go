// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import(
 "context"
 "io"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/telemetrybackend"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

func TestTelemetryReleaseRetentionRequiresEveryAcknowledgedMember(t *testing.T){
 ctx:=context.Background()
 root:=filepath.Join(t.TempDir(),"telemetry")
 r:=TelemetrySealRoute{filepath.Join(root,"spool"),filepath.Join(root,"generation-raw"),filepath.Join(root,"sealed")}
 for _,p:=range []string{r.ClaimRoot,r.Sealed}{if err:=os.MkdirAll(p,0700);err!=nil{t.Fatal(err)}}
 const host="iss-fs-01.iss.local"
 key,cert:=testTransportGenerationSigningIdentity(t,host)
 cfg:=GenerationSealConfig{SourceID:host,BatchSigner:key,BatchSigningCertificate:cert,MaxCanonicalBytes:8<<20,MaxEncodedBytes:8<<20}
 a:=&IndependentWorkingAccounting{DirectPool:true,Reserve:func(uint64)(func(uint64)error,error){return func(uint64)error{return nil},nil},Poison:func()error{t.Error("unexpected poison");return nil}}
 var members []spool.ReleasedBatch
 var ids []string
 for i:=0;i<2;i++{
  w,err:=spool.NewWriter(r.Spool,10,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
  if err!=nil{t.Fatal(err)}
  if err:=w.Append(telemetrybackend.WindowsTelemetryRecordKind,"telemetry-fixture",telemetrybackend.Entry{Version:1,Host:host,RunID:"run",Sequence:uint64(i+1),Stream:"samples",ObservedAt:time.Now().UTC(),Data:map[string]interface{}{"valid":true}});err!=nil{t.Fatal(err)}
  if err:=w.Close();err!=nil{t.Fatal(err)}
  releaseClaimFixtures(t,r.Spool,w.FinalizedBatches())
  all,err:=spool.ReadCheckpointReleases(filepath.Join(root,"release"));if err!=nil{t.Fatal(err)}
  for _,m:=range all{
   found:=false
   for _,prior:=range members{if prior==m{found=true}}
   if !found{members=append(members,m)}
  }
  g,ok,err:=StageTelemetryGeneration(ctx,r,cfg,a);if err!=nil||!ok{t.Fatal("stage",err)}
  offer,err:=transportgeneration.OfferFromPublished(g.Published);if err!=nil{t.Fatal(err)}
  decision,err:=transportgeneration.NewDecision(offer,true,"");if err!=nil{t.Fatal(err)}
  ack,err:=transportgeneration.NewAcknowledgement(transportgeneration.AcknowledgementOutcomeRecorded,exactTransportGenerationResult(t,g));if err!=nil{t.Fatal(err)}
  if _,err:=DeliverTelemetryGeneration(ctx,r,host,a,func(context.Context)(io.ReadWriteCloser,error){return telemetryTestStream{newScriptedGenerationStream(t,decision,&ack)},nil});err!=nil{t.Fatal(err)}
  if _,err:=RetireAcknowledgedTelemetry(ctx,r,host);err!=nil{t.Fatal(err)}
  if err:=ReclaimTelemetryPayload(ctx,r,host,g.GenerationID);err!=nil{t.Fatal(err)}
  ids=append(ids,g.GenerationID)
 }
 if len(members)!=2{t.Fatal("expected two members",len(members))}
 dir:=filepath.Join(root,"release")
 if err:=spool.PublishCheckpointRelease(dir,members);err!=nil{t.Fatal(err)}
 name,sha,size,err:=spool.CheckpointReleaseIdentity(members);if err!=nil{t.Fatal(err)}
 if _,ok,err:=InspectTelemetryReleaseRetirement(ctx,r,host,name,ids[:1],nil);err!=nil||ok{t.Fatal("partial coverage admitted",err)}
 if _,ok,err:=InspectTelemetryReleaseRetirement(ctx,r,host,name,ids,members[:1]);err!=nil||ok{t.Fatal("pending publisher release admitted",err)}
 got,ok,err:=InspectTelemetryReleaseRetirement(ctx,r,host,name,ids,nil)
 if err!=nil||!ok||got.Name!=name||got.SHA256!=sha||got.Bytes!=size{t.Fatal("complete coverage not admitted",err)}
 if _,err:=os.Stat(filepath.Join(dir,name));err!=nil{t.Fatal("read-only proof deleted release",err)}
}
