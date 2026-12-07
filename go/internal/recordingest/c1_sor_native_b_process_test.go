//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "bufio"
    "bytes"
    "context"
    "errors"
    "io"
    "reflect"
    "strings"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/c1handoff"
    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func c1NativeBTestPlan()c1NativeBPlan{
    receipt:=strings.Repeat("b",64)
    transfer:=strings.Repeat("a",64)
    f:=c1handoff.Frame{
        Kind:c1handoff.Start,SourceID:"source-1",GenerationID:"generation-1",
        ReceiptSHA256:receipt,Sequence:1,StartBatchIndex:1,
        ExpectedRecords:2,BatchIDs:[]string{"batch-0001","batch-0002"},
    }
    batches:=[]PreparedBatch{
        {BatchID:"batch-0001",ManifestSHA256:strings.Repeat("c",64),
            Manifest:spool.Manifest{BatchID:"batch-0001",RecordCount:1,DataBytes:40,
                DataSHA256:strings.Repeat("d",64)}},
        {BatchID:"batch-0002",ManifestSHA256:strings.Repeat("e",64),
            Manifest:spool.Manifest{BatchID:"batch-0002",RecordCount:2,DataBytes:80,
                DataSHA256:strings.Repeat("f",64)}},
    }
    ds:=[]BacklogCheckpointDescriptor{
        {SourceID:f.SourceID,GenerationID:f.GenerationID,
            ReceiptSHA256:receipt,TransferSHA256:transfer,EndBatch:1},
        {SourceID:f.SourceID,GenerationID:f.GenerationID,
            ReceiptSHA256:receipt,TransferSHA256:transfer,
            StartBatch:1,EndBatch:2,StartRecord:0,EndRecord:2,DataBytes:80},
    }
    return c1NativeBPlan{Start:f,SQLIDs:[]int64{11,12},
        Batches:batches,Descriptors:ds,Transfer:transfer}
}
func TestC1NativeBPlanRejectsChangedSourceAndGroup(t *testing.T){
    p:=c1NativeBTestPlan()
    if err:=c1ValidateNativeBPlan(p);err!=nil{t.Fatalf("valid native B plan rejected: %v",err)}
    for name,change:=range map[string]func(*c1NativeBPlan){
        "wrong SQL identity count":func(p *c1NativeBPlan){p.SQLIDs=p.SQLIDs[:1]},
        "wrong signed manifest records":func(p *c1NativeBPlan){p.Batches[1].Manifest.RecordCount=3},
        "wrong signed source batch":func(p *c1NativeBPlan){p.Batches[1].BatchID="batch-changed"},
        "wrong transfer digest":func(p *c1NativeBPlan){p.Transfer="not-a-digest"},
        "wrong group end":func(p *c1NativeBPlan){p.Descriptors[1].EndBatch=1},
        "wrong group record count":func(p *c1NativeBPlan){p.Descriptors[1].EndRecord=3},
        "wrong group data bytes":func(p *c1NativeBPlan){p.Descriptors[1].DataBytes=81},
        "wrong seed batch boundary":func(p *c1NativeBPlan){p.Descriptors[0].EndBatch=0},
        "wrong seed record boundary":func(p *c1NativeBPlan){p.Descriptors[0].EndRecord=1},
        "wrong group start record":func(p *c1NativeBPlan){p.Descriptors[1].StartRecord=1},
        "wrong signed receipt":func(p *c1NativeBPlan){p.Descriptors[1].ReceiptSHA256=strings.Repeat("0",64)},
        "extra batch in Start":func(p *c1NativeBPlan){p.Start.BatchIDs=append(p.Start.BatchIDs,"batch-0003")},
    }{
        t.Run(name,func(t *testing.T){
            p:=c1NativeBTestPlan()
            change(&p)
            if err:=c1ValidateNativeBPlan(p);err==nil{
                t.Fatal("independent B admitted changed original signed metadata")
            }
        })
    }
}
func TestC1NativeBChildRefusesUninvitedExecution(t *testing.T){
    t.Setenv("FI_C1_B_CHILD","0")
    if err:=RunC1SoRNativeBChild(context.Background(),strings.NewReader(""),io.Discard);err==nil{
        t.Fatal("native B child accepted ordinary executable invocation")
    }
}

// Direct canonical B must never fall back to the serial full-custody
// re-verification path or a clone. Receiver authentication is a mandatory
// input precondition for the tested commit-ready group scheduler.
func TestC1RealBExpectedCommitReadyProofBindsFullReceiptAndGroups(t *testing.T){
    p:=c1NativeBTestPlan()
    p.Start.StartBatchIndex=0
    p.Start.ExpectedRecords=3
    p.Descriptors[0].EndBatch=0
    p.Descriptors[1].StartBatch=0
    p.Descriptors[1].EndBatch=2
    p.Descriptors[1].EndRecord=3
    p.Descriptors[1].DataBytes=120
    p.SQLSchema="fi"
    before,err:=c1NativeBExpectedCommitReadyGroupProof(p)
    if err!=nil{t.Fatal(err)}
    if !canonicalDigest(before){t.Fatal("missing final commit-ready proof")}
    p.Batches[1].Manifest.DataSHA256=strings.Repeat("a",64)
    after,err:=c1NativeBExpectedCommitReadyGroupProof(p)
    if err!=nil{t.Fatal(err)}
    if before==after{t.Fatal("changed signed batch digest did not invalidate B group proof")}
}
func TestC1RealBRequiresReceiverCacheInsteadOfArchiveReplay(t *testing.T){
    p:=c1NativeBTestPlan()
    p.SQLSchema="fi"
    if err:=c1NativeBVerifyReceiverCommitReadyGroups(context.Background(),p,
        c1NativeBCustodyConfig{},func(int,bool)error{return nil});err==nil{
        t.Fatal("missing authenticated receiver cache allowed in canonical B")
    }
}

func TestC1CanonicalBVerifiesReadyArrivalNotSignedOrder(t *testing.T){
    scan:=bufio.NewScanner(strings.NewReader("READY 3\nREADY 2\nREADY 1\nFINAL\n"))
    var output bytes.Buffer
    var order []int
    n,err:=c1NativeBVerifyReadyArrival(context.Background(),scan,&output,3,func(wi int)error{
        order=append(order,wi)
        return nil
    })
    if err!=nil||n!=3||!reflect.DeepEqual(order,[]int{3,2,1})||
        output.String()!="PASS 3\nPASS 2\nPASS 1\n"{
        t.Fatalf("arrival proof order=%v count=%d output=%q err=%v",order,n,output.String(),err)
    }
    if !scan.Scan()||scan.Text()!="FINAL"{t.Fatal("arrival proof consumed terminal fence")}
}
func TestC1CanonicalBArrivalFailsClosed(t *testing.T){
    for _,input:=range []string{"FINAL\n","READY 2\nREADY 2\n","READY 4\n","READY 1\n"}{
        var out bytes.Buffer
        n,err:=c1NativeBVerifyReadyArrival(context.Background(),bufio.NewScanner(strings.NewReader(input)),&out,3,func(int)error{return nil})
        if err==nil||n>=3{t.Fatalf("invalid arrival sequence %q accepted: %d %v",input,n,err)}
    }
    rejected:=errors.New("independent SQL proof failed")
    var out bytes.Buffer
    n,err:=c1NativeBVerifyReadyArrival(context.Background(),bufio.NewScanner(strings.NewReader("READY 2\nREADY 1\n")), &out,2,func(int)error{return rejected})
    if n!=0||!errors.Is(err,rejected)||out.Len()!=0{t.Fatal("failed SQL proof emitted PASS")}
}

func TestC1NativeBWaitGroupsFailClosed(t *testing.T){
    ctx:=context.Background()
    v:=&c1SoRNativeB{done:make(chan struct{}),groupsProved:make(chan struct{})}
    canceled,cancel:=context.WithCancel(ctx)
    cancel()
    if err:=v.WaitGroups(canceled);!errors.Is(err,context.Canceled){t.Fatalf("cancel: %v",err)}
    close(v.groupsProved)
    if err:=v.WaitGroups(ctx);err!=nil{t.Fatal(err)}
    if _,err:=v.Commitment();err==nil{t.Fatal("group proof is not final proof")}
    bad:=&c1SoRNativeB{done:make(chan struct{}),groupsProved:make(chan struct{}),err:errors.New("child rejected evidence")}
    close(bad.done)
    if err:=bad.WaitGroups(ctx);err!=bad.err{t.Fatalf("failure: %v",err)}
    premature:=&c1SoRNativeB{done:make(chan struct{}),groupsProved:make(chan struct{})}
    close(premature.done)
    if err:=premature.WaitGroups(ctx);err==nil{t.Fatal("missing group proof accepted")}
}
