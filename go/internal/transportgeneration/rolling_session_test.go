// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package transportgeneration

import (
    "bytes"
    "encoding/binary"
    "strings"
    "testing"
    "time"
)

func TestRollingSessionInventoryAndExactReplies(t *testing.T){
    const sourceID="iss-fs-01.iss.local"
    root,issuer,leaf,key,crl,source:=testGenerationReceiveTrust(t,sourceID)
    cfg:=ReceiveConfig{Root:root,BatchIssuer:issuer,BatchCRL:crl,Source:source,CurrentTime:time.Now(),MaxCanonicalBytes:1<<20,MaxEncodedBytes:1<<20}
    a:=BatchInventoryEntry{BatchID:"a",DataBytes:100,ManifestBytes:200,DataSHA256:strings.Repeat("1",64),ManifestSHA256:strings.Repeat("2",64)}
    b:=a;b.BatchID="b"
    inventory:=BatchInventory{Version:BatchInventoryVersion,SourceID:sourceID,EnvelopeID:"one",Batches:[]BatchInventoryEntry{a,b}}
    signed,err:=SignBatchInventory(inventory,leaf,key)
    if err!=nil{t.Fatal(err)}
    sender,err:=NewRollingSenderSession(signed)
    if err!=nil{t.Fatal(err)}
    // The sender session is frozen even if the caller mutates its inventory.
    signed.Inventory.Batches[0].BatchID="mutated"
    var wire bytes.Buffer
    if err=sender.WriteInventory(&wire);err!=nil{t.Fatal(err)}
    raw:=append([]byte(nil),wire.Bytes()...)
    incoming,err:=ReadRollingInventory(&wire)
    if err!=nil{t.Fatal(err)}
    verified,err:=VerifyBatchInventory(incoming,cfg,1<<16,1<<16)
    if err!=nil{t.Fatal(err)}
    receiver,err:=verified.Session()
    if err!=nil{t.Fatal(err)}
    if receiver.Count()!=2||sender.Count()!=2{t.Fatal("wrong batch count")}
    digest:=strings.Repeat("3",64)
    send,err:=receiver.Reply(0,RollingReplySend,"")
    if err!=nil{t.Fatal(err)}
    ack,err:=receiver.Reply(0,RollingReplyRecorded,digest)
    if err!=nil{t.Fatal(err)}
    already,err:=receiver.Reply(1,RollingReplyAlreadyRecorded,digest)
    if err!=nil{t.Fatal(err)}
    for _,r:=range []RollingBatchReply{send,ack,already}{
        if err=WriteRollingBatchReply(&wire,r);err!=nil{t.Fatal(err)}
    }
    for _,want:=range []RollingBatchReply{send,ack,already}{
        got,err:=ReadRollingBatchReply(&wire)
        if err!=nil||got!=want{t.Fatalf("reply round trip: %v",err)}
    }
    if wire.Len()!=0{t.Fatal("control messages did not consume exact frames")}
    if err=sender.MatchDecision(0,send);err!=nil{t.Fatal(err)}
    if err=sender.MatchACK(0,ack);err!=nil{t.Fatal(err)}
    if err=sender.MatchDecision(1,already);err!=nil{t.Fatal(err)}
    if sender.MatchACK(0,send)==nil||sender.MatchACK(1,ack)==nil||sender.MatchACK(1,already)==nil||sender.MatchDecision(0,ack)==nil{t.Fatal("wrong phase or batch authorized")}
    bad:=ack;bad.Entry.DataSHA256=strings.Repeat("4",64)
    if sender.MatchACK(0,bad)==nil{t.Fatal("mutated entry authorized")}
    bad=ack;bad.InventorySHA256=strings.Repeat("4",64)
    if sender.MatchACK(0,bad)==nil{t.Fatal("wrong inventory authorized")}
    inventory.EnvelopeID="two"
    other,err:=SignBatchInventory(inventory,leaf,key)
    if err!=nil{t.Fatal(err)}
    otherSession,err:=NewRollingSenderSession(other)
    if err!=nil{t.Fatal(err)}
    if otherSession.MatchACK(0,ack)==nil{t.Fatal("stale envelope ACK authorized")}
    for _,n:=range []int{0,11,len(raw)-1}{
        if _,err=ReadRollingInventory(bytes.NewReader(raw[:n]));err==nil{t.Fatal("truncated inventory accepted")}
    }
    oversized:=append([]byte(nil),raw[:12]...)
    binary.BigEndian.PutUint32(oversized[8:],rollingInventoryProofMax+1)
    if _,err=ReadRollingInventory(bytes.NewReader(oversized));err==nil{t.Fatal("oversized inventory accepted")}
}
