// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

func TestFourProducerSenderInventoryAndSecurityFailureIsolation(t *testing.T){
	l,err:=ficustody.NewFourProducerWindowsLayout(`C:\FI\custody`)
	if err!=nil{t.Fatal(err)}
	qs,err:=independentProducerQueues(senderConfig{SourceID:"source"},l)
	if err!=nil||len(qs)!=4{t.Fatalf("sender inventory %d %v",len(qs),err)}
	var security string
	for _,q:=range qs{
		if q.id==ficustody.SecurityProducer{
			security=q.cfg.SpoolDir
			p,_:=l.Producer(q.id)
			if q.cfg.SpoolDir!=p.Spool||q.cfg.StageDir!=p.SenderStage{t.Fatal("Security sender paths differ")}
		}
	}
	if security==""{t.Fatal("Security queue absent")}
	ctx,cancel:=context.WithCancel(context.Background())
	defer cancel()
	entered:=make(chan string,4)
	failed:=make(chan ficustody.ProducerID,1)
	done:=make(chan error,1)
	failure:=errors.New("Security fixture fail-stop")
	go func(){done<-superviseIndependentProducerQueues(ctx,qs,func(ctx context.Context,cfg senderConfig)error{
		entered<-cfg.SpoolDir
		if cfg.SpoolDir==security{return failure}
		<-ctx.Done()
		return nil
	},func(id ficustody.ProducerID,_ error)error{failed<-id;return nil})}()
	for i:=0;i<4;i++{
		select{case <-entered:case <-time.After(5*time.Second):t.Fatal("producer startup serialized")}
	}
	select{case id:=<-failed:if id!=ficustody.SecurityProducer{t.Fatal("wrong failed queue")}
	case <-time.After(5*time.Second):t.Fatal("missing Security failure")}
	select{case <-done:t.Fatal("healthy producers stopped");default:}
	cancel()
	select{case err:=<-done:if !errors.Is(err,failure){t.Fatalf("lost failure: %v",err)}
	case <-time.After(5*time.Second):t.Fatal("sender did not join")}
}

func TestFourProducerSenderRejectsIncompleteAndAliasedInventory(t *testing.T){
	l,err:=ficustody.NewFourProducerWindowsLayout(`C:\FI\custody`)
	if err!=nil{t.Fatal(err)}
	qs,err:=independentProducerQueues(senderConfig{SourceID:"source"},l)
	if err!=nil{t.Fatal(err)}
	run:=func(context.Context,senderConfig)error{t.Fatal("invalid lane started");return nil}
	report:=func(ficustody.ProducerID,error)error{return nil}
	if err:=superviseIndependentProducerQueues(context.Background(),qs[1:],run,report);err==nil{t.Fatal("missing server accepted")}
	bad:=append([]producerQueue(nil),qs...)
	bad[3].cfg.SpoolDir=strings.ToUpper(bad[0].cfg.SpoolDir)
	if err:=superviseIndependentProducerQueues(context.Background(),bad,run,report);err==nil{t.Fatal("case-insensitive alias accepted")}
	bad=append([]producerQueue(nil),qs...)
	bad[3].cfg.StageDir=bad[1].cfg.SpoolDir
	if err:=superviseIndependentProducerQueues(context.Background(),bad,run,report);err==nil{t.Fatal("cross-role alias accepted")}
}
