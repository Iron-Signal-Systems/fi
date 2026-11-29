// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import(
    "context"
    "errors"
    "os"
    "testing"
    "time"

    "golang.org/x/sys/windows/svc"
)

func TestFIv1SenderDoesNotClaimRunningBeforeNativeOriginIsCommitted(t *testing.T){
    statuses:=make(chan svc.Status,10)
    requests:=make(chan svc.ChangeRequest,2)
    calls:=0
    stopped,err:=awaitFirstReleaseSenderNativeReady(
        context.Background(),senderConfig{USNMode:"volume-source-v1"},
        requests,statuses,
        func(senderConfig)error{
            calls++
            if calls<3{return os.ErrNotExist}
            return nil
        },
        time.Millisecond,100*time.Millisecond,
    )
    if err!=nil||stopped||calls<3{
        t.Fatalf("FI sender did not wait for original native custody: stopped=%v err=%v calls=%d",stopped,err,calls)
    }
    close(statuses)
    for status:=range statuses{
        if status.State==svc.Running{
            t.Fatal("FI sender advertised Running while original source unproved")
        }
    }
}

func TestFIv1SenderStopsWhileAwaitingNativeCollectorSeed(t *testing.T){
    statuses:=make(chan svc.Status,10)
    requests:=make(chan svc.ChangeRequest,2)
    requests<-svc.ChangeRequest{Cmd:svc.Stop}
    stopped,err:=awaitFirstReleaseSenderNativeReady(
        context.Background(),senderConfig{},requests,statuses,
        func(senderConfig)error{return os.ErrNotExist},
        time.Millisecond,time.Second,
    )
    if err!=nil||!stopped{t.Fatalf("FI sender did not accept SCM Stop while waiting: %v %v",stopped,err)}
    close(statuses)
    sawStop:=false
    for status:=range statuses{
        if status.State==svc.Running{t.Fatal("FI sender became Running with missing custody")}
        if status.State==svc.StopPending{sawStop=true}
    }
    if !sawStop{t.Fatal("FI sender stopped without reporting StopPending")}
}

func TestFIv1SenderRejectsCorruptOriginalNativeSeedWithoutRetry(t *testing.T){
    statuses:=make(chan svc.Status,10)
    calls:=0
    stopped,err:=awaitFirstReleaseSenderNativeReady(
        context.Background(),senderConfig{},nil,statuses,
        func(senderConfig)error{
            calls++
            return errors.New("native protected DACL altered")
        },
        time.Millisecond,time.Second,
    )
    if err==nil||stopped||calls!=1{
        t.Fatalf("FI sender retried corrupt custody into fabricated authority: stopped=%v err=%v calls=%d",stopped,err,calls)
    }
}

func TestFIv1SenderMissingOriginalSourceTimesOutWithoutSuccess(t *testing.T){
    statuses:=make(chan svc.Status,50)
    stopped,err:=awaitFirstReleaseSenderNativeReady(
        context.Background(),senderConfig{},nil,statuses,
        func(senderConfig)error{return os.ErrNotExist},
        time.Millisecond,5*time.Millisecond,
    )
    if err==nil||stopped||!errors.Is(err,os.ErrNotExist){
        t.Fatalf("FI sender turned absent original custody into success: %v %v",stopped,err)
    }
}
