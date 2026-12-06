//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "errors"
    "testing"
    "time"
)

func TestC1IndependentFamilyCreditReclaimsLaterCommit(t *testing.T){
    for _,family:=range []privateP6Family{privateP6Security,privateP6File,privateP6Coverage,privateP6Other}{
        t.Run(privateP6FamilyNames[family],func(t *testing.T){
            ctx,cancel:=context.WithTimeout(context.Background(),time.Second)
            defer cancel()
            head,middle,last:=make(chan error,1),make(chan error,1),make(chan error,1)
            lane:=&privateC1SQLLane{family:family,outstanding:[]chan error{head,middle,last}}
            w:=&privateC1FiveSQL{ctx:ctx}
            w.lanes[family]=lane
            firstFence:=&privateC1SourceAck{done:make(chan struct{})}
            middleFence:=&privateC1SourceAck{done:make(chan struct{})}
            lastFence:=&privateC1SourceAck{done:make(chan struct{})}
            if family==privateP6File{
                lane.fileReceipts=[]*privateC1SourceAck{firstFence,middleFence,lastFence}
            }
            close(middleFence.done)
            middle<-nil
            close(middle)
            if err:=w.waitAnyFamily(ctx,family);err!=nil{t.Fatal(err)}
            if len(lane.outstanding)!=2||lane.outstanding[0]!=head||lane.outstanding[1]!=last{
                t.Fatal("wrong reader credit retired")
            }
            if family==privateP6File{
                if len(lane.fileReceipts)!=2||lane.fileReceipts[0]!=firstFence||lane.fileReceipts[1]!=lastFence{
                    t.Fatal("unresolved File prerequisite lost")
                }
            }
            failure:=errors.New("earlier SQL commit failed")
            firstFence.err=failure
            close(firstFence.done)
            head<-failure
            close(head)
            if err:=w.WaitFamily(ctx,family);!errors.Is(err,failure){
                t.Fatalf("final family drain lost error: %v",err)
            }
        })
    }
}

func TestC1FileCreditCannotReleaseUnclosedCommitFence(t *testing.T){
    ctx:=context.Background()
    ack:=make(chan error,1)
    ack<-nil
    close(ack)
    fence:=&privateC1SourceAck{done:make(chan struct{})}
    lane:=&privateC1SQLLane{family:privateP6File,outstanding:[]chan error{ack},fileReceipts:[]*privateC1SourceAck{fence}}
    w:=&privateC1FiveSQL{ctx:ctx}
    w.lanes[privateP6File]=lane
    if err:=w.waitAnyFamily(ctx,privateP6File);err==nil||w.failed==nil{
        t.Fatal("unclosed File commit fence accepted")
    }
    if len(lane.fileReceipts)!=1||lane.fileReceipts[0]!=fence{
        t.Fatal("invalid ACK released unresolved prerequisite")
    }
}
