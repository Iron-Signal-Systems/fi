// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import(
 "context"
 "errors"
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
func TestTelemetryDirectSealRetainsExactSourceAndReusesGeneration(t *testing.T){
 for _,foreign:=range []bool{false,true}{
  ctx:=context.Background()
  root:=filepath.Join(t.TempDir(),"telemetry")
  r:=TelemetrySealRoute{filepath.Join(root,"spool"),filepath.Join(root,"generation-raw"),filepath.Join(root,"sealed")}
  for _,p:=range []string{r.ClaimRoot,r.Sealed}{if err:=os.MkdirAll(p,0700);err!=nil{t.Fatal(err)}}
  const source="iss-fs-01.iss.local"
  w,err:=spool.NewWriter(r.Spool,10,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
  if err!=nil{t.Fatal(err)}
  kind:=telemetrybackend.WindowsTelemetryRecordKind
  if foreign{kind="Fixture"}
  if err:=w.Append(kind,"telemetry-fixture",telemetrybackend.Entry{Version:1,Host:source,RunID:"run",Sequence:1,Stream:"samples",ObservedAt:time.Now().UTC(),Data:map[string]interface{}{"valid":true}});err!=nil{t.Fatal(err)}
  if err:=w.Close();err!=nil{t.Fatal(err)}
  batches:=w.FinalizedBatches()
  releaseClaimFixtures(t,r.Spool,batches)
  key,cert:=testTransportGenerationSigningIdentity(t,source)
  deny:=true
  calls:=0
  a:=&IndependentWorkingAccounting{DirectPool:true,Reserve:func(n uint64)(func(uint64)error,error){
   calls++
   if deny&&n>1<<20{return nil,ErrIndependentPoolCapacity}
   return func(actual uint64)error{if actual>n{t.Fatal("reservation exceeded")};return nil},nil
  },Poison:func()error{t.Error("unexpected poison");return nil}}
  cfg:=GenerationSealConfig{SourceID:source,BatchSigner:key,BatchSigningCertificate:cert,MaxCanonicalBytes:8<<20,MaxEncodedBytes:8<<20}
  _,ok,err:=StageTelemetryGeneration(ctx,r,cfg,a)
  if ok||err==nil{t.Fatal("unexpected first seal",foreign)}
  if !foreign&&!errors.Is(err,ErrIndependentPoolCapacity){t.Fatal("capacity denial not returned",err)}
  for _,b:=range batches{if _,err:=spool.VerifyManifest(b.ManifestPath);err!=nil{t.Fatal("source lost",err)}}
  deny=false
  g,ok,err:=StageTelemetryGeneration(ctx,r,cfg,a)
  if foreign{if ok||err==nil{t.Fatal("foreign record signed")};continue}
  if err!=nil||!ok{t.Fatal("retry failed",err)}
  n:=calls
  again,ok,err:=StageTelemetryGeneration(ctx,r,cfg,a)
  if err!=nil||!ok||again.GenerationID!=g.GenerationID||calls!=n{t.Fatal("signed retry allocated or changed identity",err)}
  if _,err:=os.Stat(filepath.Join(independentClaimDir(r.ClaimRoot),"snapshot"));!os.IsNotExist(err){t.Fatal("unnecessary snapshot")}
  for _,b:=range batches{if _,err:=spool.VerifyManifest(b.ManifestPath);err!=nil{t.Fatal("source removed before handoff",err)}}
  if _,err:=RetireAcknowledgedTelemetry(ctx,r,source);err==nil{t.Fatal("retirement without ACK")}
  offer,err:=transportgeneration.OfferFromPublished(g.Published);if err!=nil{t.Fatal(err)}
  decision,err:=transportgeneration.NewDecision(offer,true,"");if err!=nil{t.Fatal(err)}
  transfer:=exactTransportGenerationResult(t,g)
  ack,err:=transportgeneration.NewAcknowledgement(transportgeneration.AcknowledgementOutcomeRecorded,transfer);if err!=nil{t.Fatal(err)}
  opens:=0
  open:=func(ack *transportgeneration.Acknowledgement)OpenTelemetryPeer{return func(context.Context)(io.ReadWriteCloser,error){opens++;return telemetryTestStream{newScriptedGenerationStream(t,decision,ack)},nil}}
  if _,err:=DeliverTelemetryGeneration(ctx,r,source,a,open(nil));err==nil{t.Fatal("missing ACK accepted")}
  if _,err:=RetireAcknowledgedTelemetry(ctx,r,source);err==nil{t.Fatal("lost ACK allowed retirement")}
  if _,err:=DeliverTelemetryGeneration(ctx,r,source,a,open(&ack));err!=nil{t.Fatal(err)}
  // Simulate interruption after moving only the first manifest.
  dir:=independentClaimDir(r.ClaimRoot)
  retired:=filepath.Join(dir,"retired-source")
  if err:=os.Mkdir(retired,0700);err!=nil{t.Fatal(err)}
  if err:=os.Rename(batches[0].ManifestPath,filepath.Join(retired,filepath.Base(batches[0].ManifestPath)));err!=nil{t.Fatal(err)}
  if _,ok,err:=StageTelemetryGeneration(ctx,r,cfg,a);err!=nil||!ok{t.Fatal("ACKed interrupted retirement could not resume",err)}
  if _,err:=DeliverTelemetryGeneration(ctx,r,source,a,open(nil));err!=nil||opens!=2{t.Fatal("ACK replay opened peer",opens,err)}
  done,err:=RetireAcknowledgedTelemetry(ctx,r,source)
  if err!=nil{t.Fatal(err)}
  proof,err:=InspectTelemetryRetirement(ctx,r,source,g.GenerationID)
  if err!=nil||!proof.RetiredSource||!proof.Sealed||proof.Transfer!=transfer{t.Fatal("retirement proof differs",err)}
  for _,b:=range batches{
   if _,err:=os.Stat(b.DataPath);!os.IsNotExist(err){t.Fatal("retired source still visible")}
   if _,err:=os.Stat(filepath.Join(done,"retired-source",filepath.Base(b.DataPath)));err!=nil{t.Fatal("source deleted without authority",err)}
  }
  if err:=ReclaimTelemetryPayload(ctx,r,source,g.GenerationID);err!=nil{t.Fatal(err)}
  proof,err=InspectTelemetryRetirement(ctx,r,source,g.GenerationID)
  if err!=nil||proof.RetiredSource||proof.Sealed||proof.Transfer!=transfer{t.Fatal("reclaimed proof differs",err)}
  if err:=ReclaimTelemetryPayload(ctx,r,source,g.GenerationID);err!=nil{t.Fatal("reclaim replay failed",err)}
  for _,name:=range []string{"intent.json","acknowledgement.json"}{if _,err:=os.Stat(filepath.Join(done,name));err!=nil{t.Fatal("receipt lost",err)}}
 }
}

// The scripted fixture has no socket; its close is a no-op.
type telemetryTestStream struct{io.ReadWriter}
func(telemetryTestStream)Close()error{return nil}
