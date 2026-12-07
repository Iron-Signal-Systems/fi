//go:build fi_c1_sor_dev

package recordingest

import (
 "context"
 "testing"
 "github.com/Iron-Signal-Systems/fi/go/internal/generationrecorder"
)

func TestC1V1DependencyDecisions(t *testing.T){
 d:=c1V1Demand{counts:map[string]int64{"104":2}}
 event:=c1V1Event{d.identity,"104"}
 empty:=c1V1Proof{}
 if ok,_,err:=c1V1Decide(d,empty,empty);ok||err!=nil{t.Fatalf("missing header not deferred: %t %v",ok,err)}
 a:=c1V1Proof{headers:1,expected:3,events:1,minCount:3,maxCount:3,triggers:map[c1V1Event]int64{event:1}}
 if ok,_,err:=c1V1Decide(d,a,empty);ok||err!=nil{t.Fatalf("missing external event not deferred: %t %v",ok,err)}
 l:=c1V1Proof{events:1,minCount:3,maxCount:3,triggers:map[c1V1Event]int64{event:1}}
 if ok,local,err:=c1V1Decide(d,a,l);!ok||!local||err!=nil{t.Fatalf("split original custody not admitted: %t %t %v",ok,local,err)}
 a.events=2;a.triggers[event]=2
 if ok,local,err:=c1V1Decide(d,a,empty);!ok||local||err!=nil{t.Fatalf("accepted dependency not admitted: %t %t %v",ok,local,err)}
 a.events=3;a.triggers[event]=1
 if _,_,err:=c1V1Decide(d,a,empty);err==nil{t.Fatal("forged complete interval trigger deferred instead of rejected")}
 l.headers=1
 if _,_,err:=c1V1Decide(d,a,l);err==nil{t.Fatal("duplicate source header admitted")}
}

func TestC1V1LaterLocalVolumeParentsBeforeSelective(t *testing.T){
 ctx:=context.Background()
 sink:=&c1USNVolumeLaneProbe{}
 b,err:=newPrivateP6Buffers(1,sink)
 if err!=nil{t.Fatal(err)}
 b.deferV1Selective=true
 for i,k:=range []string{"USNSelectiveObservation","USNVolumeHeader","USNVolumeChange"}{
   if err=b.Add(ctx,testC1P6USNRow(int64(i+1),k));err!=nil{t.Fatal(err)}
 }
 if err=b.Finish(ctx);err!=nil{t.Fatal(err)}
 if len(sink.groups)!=3||sink.groups[0][0].prepared.Record.RecordKind!="USNVolumeHeader"||
    sink.groups[1][0].prepared.Record.RecordKind!="USNVolumeChange"||
    sink.groups[2][0].prepared.Record.RecordKind!="USNSelectiveObservation"||
    sink.groups[2][0].ordinal!=1||sink.sourceCount!=3||b.total!=3{
   t.Fatal("same-generation dependency reordered source identity or typed parents")
 }
}

func TestC1V1ReceiverInventorySkipsNonselectiveDataOnly(t *testing.T){
 ctx:=context.Background()
 // The nonexistent file proves this is a genuine no-read fast path.
 g:=&PreparedGeneration{
   Batches:[]PreparedBatch{{DataPath:"/nonexistent-fi-admission-fixture"}},
   receiverUSNKindIndex:[]generationrecorder.ReceiverUSNBatchKinds{
     {Records:1,Bytes:100,Flags:generationrecorder.ReceiverUSNKindRaw},
   },
 }
 p,err:=c1V1ScanAdmission(ctx,g)
 if err!=nil||len(p.demands)!=0{t.Fatalf("raw-only authenticated index did not skip admission read: %v",err)}
 for _,flags:=range []uint8{generationrecorder.ReceiverUSNKindUnknown,generationrecorder.ReceiverUSNKindSelective}{
   g.receiverUSNKindIndex[0].Flags=flags
   if _,err=c1V1ScanAdmission(ctx,g);err==nil{t.Fatal("inconclusive/selective index bypassed original scan")}
 }
 g.receiverUSNKindIndex=nil
 if _,err=c1V1ScanAdmission(ctx,g);err==nil{t.Fatal("old cache bypassed original scan")}
}

func TestC1V1AdmissionWindowLimitsAreNotGenerationLimits(t *testing.T){
 p:=&c1V1Plan{selectiveBytes:c1V1SelectiveMaxBytes-1}
 if c1V1AdmissionWindowFull(p,1,1)||!c1V1AdmissionWindowFull(p,2,1){t.Fatal("signed byte window boundary")}
 p=&c1V1Plan{triggers:c1V1MaxTriggers-1}
 if c1V1AdmissionWindowFull(p,1,1)||!c1V1AdmissionWindowFull(p,1,2){t.Fatal("trigger window boundary")}
 p=&c1V1Plan{demands:make([]c1V1Demand,c1V1SelectiveMaxRows)}
 if !c1V1AdmissionWindowFull(p,1,1){t.Fatal("row window boundary")}
 p=&c1V1Plan{}
 if c1V1AdmissionWindowFull(p,1,1){t.Fatal("fresh proof window rejected")}
}
func TestC1V1ExternalOnlyWindowEligibility(t *testing.T){
 g:=&PreparedGeneration{
  Batches:[]PreparedBatch{{},{}},
  receiverUSNKindIndex:[]generationrecorder.ReceiverUSNBatchKinds{
   {Records:1,Bytes:100,Flags:generationrecorder.ReceiverUSNKindSelective},
   {Records:1,Bytes:100,Flags:generationrecorder.ReceiverUSNKindSelective},
  },
 }
 if !c1V1CanWindowAdmission(g){t.Fatal("type-separated selective inventory denied")}
 for _,flags:=range []uint8{generationrecorder.ReceiverUSNKindRaw,generationrecorder.ReceiverUSNKindUnknown}{
  g.receiverUSNKindIndex[1].Flags=flags
  if c1V1CanWindowAdmission(g){t.Fatal("mixed or inconclusive inventory admitted")}
 }
 g.receiverUSNKindIndex=nil
 if c1V1CanWindowAdmission(g){t.Fatal("missing inventory admitted")}
}

func TestC1V1DeferredPlanAggregateBudget(t *testing.T){
    key:=c1ReadyGenerationKey{source:"s",generation:"g"}
    cases:=[]struct{
        name string
        cached,next *c1V1Plan
    }{
        {"bytes",&c1V1Plan{selectiveBytes:c1V1SelectiveMaxBytes-1},&c1V1Plan{selectiveBytes:2}},
        {"rows",&c1V1Plan{demands:make([]c1V1Demand,c1V1SelectiveMaxRows)},&c1V1Plan{demands:make([]c1V1Demand,1)}},
        {"triggers",&c1V1Plan{triggers:c1V1MaxTriggers-1},&c1V1Plan{triggers:2}},
    }
    for _,tc:=range cases{
        t.Run(tc.name,func(t *testing.T){
            cache:=map[c1ReadyGenerationKey]*c1V1Plan{key:tc.cached}
            if !c1V1CanCacheDeferredPlan(nil,tc.cached)||!c1V1CanCacheDeferredPlan(nil,tc.next){
                t.Fatal("individually bounded proof plan rejected")
            }
            if c1V1CanCacheDeferredPlan(cache,tc.next){
                t.Fatal("aggregate proof budget exceeded")
            }
            delete(cache,key)
            if !c1V1CanCacheDeferredPlan(cache,tc.next){
                t.Fatal("released budget not available")
            }
        })
    }
    cache:=map[c1ReadyGenerationKey]*c1V1Plan{key:{selectiveBytes:c1V1SelectiveMaxBytes-1,triggers:c1V1MaxTriggers-1}}
    if !c1V1CanCacheDeferredPlan(cache,&c1V1Plan{selectiveBytes:1,triggers:1}){
        t.Fatal("exact aggregate budget rejected")
    }
    if c1V1CanCacheDeferredPlan(cache,nil){t.Fatal("nil plan admitted")}
}
