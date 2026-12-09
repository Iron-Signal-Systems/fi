// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build !windows

package generationrecorder

import (
    "bytes"
    "context"
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "io"
    "net"
    "os"
    "path/filepath"
    "testing"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

func TestRollingCoordinatorSessionRetryAndWrongOrder(t *testing.T){
    const sourceID="iss-fs-01.iss.local"
    root,issuer,leaf,key,crl,source:=newCustodyRecorderTrust(t,sourceID)
    cfg:=RollingSessionConfig{Receive:transportgeneration.ReceiveConfig{Root:root,BatchIssuer:issuer,BatchCRL:crl,Source:source,CurrentTime:time.Now(),MaxCanonicalBytes:1<<20,MaxEncodedBytes:1<<20},Semantic:Config{MaxManifestBytes:1<<16},MaxDataBytes:1<<16,MaxWireData:1<<20,DecoderConcurrency:4}
    data:=[]byte("{\"record\":1}\n")
    digest:=func(p []byte)string{h:=sha256.Sum256(p);return hex.EncodeToString(h[:])}
    ids:=[]string{"20260918T170000.000000000Z-0011223344556677","20260918T170001.000000000Z-0011223344556688"}
    entries:=make([]transportgeneration.BatchInventoryEntry,2)
    manifests:=make([][]byte,2)
    for i,id:=range ids{
        p,err:=json.Marshal(recorderManifest(id,data,""))
        if err!=nil{t.Fatal(err)}
        manifests[i]=p
        entries[i]=transportgeneration.BatchInventoryEntry{BatchID:id,DataBytes:uint64(len(data)),DataSHA256:digest(data),ManifestBytes:uint64(len(p)),ManifestSHA256:digest(p)}
    }
    custody,recorded:=t.TempDir(),t.TempDir()
    for _,dir:=range []string{custody,recorded}{if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}}
    ledger,err:=NewRollingRecordedLedger(recorded)
    if err!=nil{t.Fatal(err)}
    q,err:=NewRollingReadyQueue(ledger)
    if err!=nil{t.Fatal(err)}
    c,err:=NewRollingBatchCoordinator(q,custody)
    if err!=nil{t.Fatal(err)}
    connect:=func(envelope string,roster []transportgeneration.BatchInventoryEntry,config RollingSessionConfig)(net.Conn,*transportgeneration.RollingBatchSession,<-chan error){
        t.Helper()
        signed,err:=transportgeneration.SignBatchInventory(transportgeneration.BatchInventory{Version:transportgeneration.BatchInventoryVersion,SourceID:sourceID,EnvelopeID:envelope,Batches:roster},leaf,key)
        if err!=nil{t.Fatal(err)}
        session,err:=transportgeneration.NewRollingSenderSession(signed)
        if err!=nil{t.Fatal(err)}
        client,server:=net.Pipe()
        deadline:=time.Now().Add(10*time.Second)
        _=client.SetDeadline(deadline);_=server.SetDeadline(deadline)
        done:=make(chan error,1)
        go func(){defer server.Close();done<-c.ServeAuthenticatedRollingSession(context.Background(),server,server,config)}()
        t.Cleanup(func(){_ = client.Close();_ = server.Close()})
        if err=session.WriteInventory(client);err!=nil{t.Fatal(err)}
        return client,session,done
    }
    decision:=func(client net.Conn,session *transportgeneration.RollingBatchSession,ordinal uint32,want string){
        t.Helper()
        r,err:=transportgeneration.ReadRollingBatchReply(client)
        if err!=nil{t.Fatal(err)}
        if err=session.MatchDecision(ordinal,r);err!=nil||r.Outcome!=want{t.Fatalf("decision %s: %v",r.Outcome,err)}
    }
    client,session,done:=connect("wrong-order",entries,cfg)
    decision(client,session,0,transportgeneration.RollingReplySend)
    // Send only the wrong header. It must be rejected before custody.
    header:=append([]byte("FIBAT001"),byte(len(ids[1])))
    header=append(header,ids[1]...)
    _,_=client.Write(header)
    if err=<-done;err==nil{t.Fatal("wrong ordinal accepted")}
    if names,err:=q.Names(2);err!=nil||len(names)!=0{t.Fatal("wrong ordinal published")}
    client,session,done=connect("first",entries,cfg)
    for i:=range entries{
        decision(client,session,uint32(i),transportgeneration.RollingReplySend)
        if err=transportgeneration.WriteRollingBatchFrame(client,entries[i],bytes.NewReader(manifests[i]),bytes.NewReader(data),cfg.MaxWireData);err!=nil{t.Fatal(err)}
        ack,err:=transportgeneration.ReadRollingBatchReply(client)
        if err!=nil{t.Fatal(err)}
        if err=session.MatchACK(uint32(i),ack);err!=nil{t.Fatal(err)}
        names,err:=q.Names(2)
        if err!=nil||len(names)!=i+1{t.Fatalf("ACK before durable READY: %v",err)}
    }
    if err=<-done;err!=nil{t.Fatal(err)}
    // The exact READY entry provides one downstream stream with original
    // metadata. This is a preparation handoff, not an Accepted receipt.
    for _,e:=range entries{
        name:=rollingRecordedName(sourceID,e.BatchID)
        err=q.ConsumeOriginal(name,custody,cfg.Semantic,func(input RollingPreparedInput,r io.Reader)error{
            if input.Ready.Receipt.Original.Entry!=e||input.Manifest.BatchID!=e.BatchID||input.Manifest.RecordCount!=1||input.SignedInventory.Inventory.SourceID!=sourceID{t.Fatal("wrong prepared input")}
            p,err:=io.ReadAll(r)
            if err!=nil{return err}
            if !bytes.Equal(p,data){t.Fatal("wrong original stream")}
            return nil
        })
        if err!=nil{t.Fatal(err)}
    }
    client,session,done=connect("retry",entries,cfg)
    for i:=range entries{decision(client,session,uint32(i),transportgeneration.RollingReplyAlreadyRecorded)}
    if err=<-done;err!=nil{t.Fatal(err)}
    // Simulate missing READY without independent B proof. Must fail closed.
    if err=os.Remove(filepath.Join(q.dir,rollingRecordedName(sourceID,ids[0])));err!=nil{t.Fatal(err)}
    client,_,done=connect("ambiguous",entries[:1],cfg)
    if _,err=transportgeneration.ReadRollingBatchReply(client);err==nil{t.Fatal("recorded-only ACK without B authority")}
    if err=<-done;err==nil{t.Fatal("ambiguous recorded-only state accepted")}
    // Isolated receiver-only recovery may restore exact retained custody.
    cfg.RecoverRecordedOnly=true
    client,session,done=connect("receiver-recovery",entries[:1],cfg)
    decision(client,session,0,transportgeneration.RollingReplyAlreadyRecorded)
    if err=<-done;err!=nil{t.Fatal(err)}
    if names,err:=q.Names(2);err!=nil||len(names)!=2{t.Fatal("retained original not recovered")}
    cfg.RecoverRecordedOnly=false
    if err=os.Remove(filepath.Join(q.dir,rollingRecordedName(sourceID,ids[0])));err!=nil{t.Fatal(err)}
    // Simulate a future exact durable B authority; do not recreate READY.
    cfg.Accepted=func(_ context.Context,r RollingRecordedReceipt,h string)(bool,error){return r.Original.Entry==entries[0]&&len(h)==64,nil}
    client,session,done=connect("accepted-retry",entries[:1],cfg)
    decision(client,session,0,transportgeneration.RollingReplyAlreadyRecorded)
    if err=<-done;err!=nil{t.Fatal(err)}
    if names,err:=q.Names(2);err!=nil||len(names)!=1{t.Fatal("accepted batch resurrected")}
    // Real receiver retirement for an exact publisher handoff.
    handoffRoot:=t.TempDir()
    if err=os.Chmod(handoffRoot,0700);err!=nil{t.Fatal(err)}
    ready,err:=q.Read(rollingRecordedName(sourceID,ids[1]));if err!=nil{t.Fatal(err)}
    marker:=RollingAcceptanceHandoff{Ready:ready,SQLBatchID:1,ProofSHA256:digest([]byte("B proof"))}
    wrong:=marker;wrong.Ready.ReceiptSHA256=digest([]byte("wrong"))
    if err=PublishRollingAcceptance(handoffRoot,wrong);err==nil{t.Fatal("wrong receipt published")}
    if err=PublishRollingAcceptance(handoffRoot,marker);err!=nil{t.Fatal(err)}
    if err=c.WithBatchOwnership(context.Background(),sourceID,ids[1],func()error{
        if n,e:=c.ReclaimAccepted(context.Background(),handoffRoot,16);e!=nil||n!=0{t.Fatalf("busy stripe reclaim: %d %v",n,e)}
        return nil
    });err!=nil{t.Fatal(err)}
    if n,err:=c.ReclaimAccepted(context.Background(),handoffRoot,16);err!=nil||n!=1{t.Fatalf("reclaim: %d %v",n,err)}
    if names,err:=q.Names(2);err!=nil||len(names)!=0{t.Fatal("accepted READY retained")}
    if n,err:=c.ReclaimAccepted(context.Background(),handoffRoot,16);err!=nil||n!=0{t.Fatalf("empty reclaim: %d %v",n,err)}
    if prior,ok,err:=ledger.LookupExact(sourceID,entries[1]);err!=nil||!ok||prior!=ready.Receipt{t.Fatal("recorded ledger lost")}
    cfg.Accepted=c.LookupRetiredAcceptance
    cfg.RecoverRecordedOnly=true // Integrated mode must not resurrect a retired batch.
    client,session,done=connect("retired-exact-retry",entries[1:],cfg)
    decision(client,session,0,transportgeneration.RollingReplyAlreadyRecorded)
    if err=<-done;err!=nil{t.Fatal(err)}
    // Re-published exact handoff is idempotent after removal.
    if err=PublishRollingAcceptance(handoffRoot,marker);err!=nil{t.Fatal(err)}
    if n,err:=c.ReclaimAccepted(context.Background(),handoffRoot,16);err!=nil||n!=1{t.Fatalf("retirement retry: %d %v",n,err)}
}

func TestRollingCoordinatorOwnershipCancellation(t *testing.T){
    dir:=t.TempDir()
    if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
    l,err:=NewRollingRecordedLedger(dir)
    if err!=nil{t.Fatal(err)}
    q,err:=NewRollingReadyQueue(l)
    if err!=nil{t.Fatal(err)}
    c,err:=NewRollingBatchCoordinator(q,t.TempDir())
    if err!=nil{t.Fatal(err)}
    err=c.WithBatchOwnership(context.Background(),"source","batch",func()error{
        ctx,cancel:=context.WithTimeout(context.Background(),20*time.Millisecond)
        defer cancel()
        err:=c.WithBatchOwnership(ctx,"source","batch",func()error{t.Fatal("duplicate owner");return nil})
        if err!=context.DeadlineExceeded{t.Fatalf("ownership did not cancel: %v",err)}
        return nil
    })
    if err!=nil{t.Fatal(err)}
    if err=c.WithBatchOwnership(context.Background(),"source","batch",func()error{return nil});err!=nil{t.Fatal(err)}
}
