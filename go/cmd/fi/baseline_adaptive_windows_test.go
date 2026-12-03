// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Iron-Signal-Systems/fi/go/internal/adaptivework"
	"github.com/Iron-Signal-Systems/fi/go/internal/rooteval"
	"github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
)

func TestAdaptiveBaselineAdmissionUsesOneBoundAndHonorsCancellation(t *testing.T){
	settings:=adaptivework.DefaultSettings()
	settings.MaxWorkers=2
	a,err:=newBaselineAdaptiveAdmission(settings,func()(float64,bool){return 10,true})
	if err!=nil{t.Fatal(err)}
	ctx:=context.Background()
	if err:=a.acquire(ctx);err!=nil{t.Fatal(err)}
	if err:=a.acquire(ctx);err!=nil{t.Fatal(err)}
	wait,cancel:=context.WithTimeout(ctx,80*time.Millisecond)
	defer cancel()
	if err:=a.acquire(wait);!errors.Is(err,context.DeadlineExceeded){t.Fatalf("unbounded worker admission: %v",err)}
	if err:=a.finish(1,false);err!=nil{t.Fatal(err)}
	if err:=a.acquire(ctx);err!=nil{t.Fatal(err)}
	if err:=a.finish(1,false);err!=nil{t.Fatal(err)}
	if err:=a.finish(0,false);err!=nil{t.Fatal(err)}
	s:=a.controller.Stats()
	if s.Busy!=0||s.WorkersPeak!=2||s.Records!=2{t.Fatalf("bad controller accounting %+v",s)}
}

func TestAdaptiveBaselineStreamKeepsProgressBeyondBlockedHash(t *testing.T){
	const root=`G:\FI-Test`
	j,err:=rooteval.Open(filepath.Join(t.TempDir(),"run"),root,"adaptive","2026-12-02T21:00:00Z")
	if err!=nil{t.Fatal(err)}
	defer j.Close()
	first,err:=j.ReadWindow(1)
	if err!=nil||len(first)!=1{t.Fatalf("initial: %v",err)}
	for i:=0;i<400;i++{
		if err:=j.AppendChild(fmt.Sprintf("%s\\task-%03d",root,i));err!=nil{t.Fatal(err)}
	}
	if err:=j.Commit(first[0].Next,rooteval.Counters{Entries:1},nil);err!=nil{t.Fatal(err)}
	settings:=adaptivework.DefaultSettings()
	settings.MaxWorkers=3
	a,err:=newBaselineAdaptiveAdmission(settings,func()(float64,bool){return 10,true})
	if err!=nil{t.Fatal(err)}
	ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second)
	defer cancel()
	ctx=context.WithValue(ctx,baselineAdmissionKey{},a)
	hold:=make(chan struct{})
	blocked:=make(chan struct{})
	later:=make(chan struct{})
	var seen atomic.Int32
	var firstObserved atomic.Bool
	done:=make(chan error,1)
	go func(){
		done<-streamBaselineJournalWithInterval(ctx,j,3,func()(baselineTaskObserver,error){
			return &fixtureBaselineObserver{observe:func(ctx context.Context,path string)(ntfs.Observation,error){
				// Worker execution order is deliberately not FIFO. Block the first
				// actually admitted observer so the test always exercises scaling
				// while an operation holds its permit, not a task that runs last.
				if firstObserved.CompareAndSwap(false,true){
					close(blocked)
					select{case <-hold:case <-ctx.Done():return ntfs.Observation{},ctx.Err()}
				}
				return ntfs.Observation{ObservedAt:path},nil
			}},nil
		},func(string)bool{return false},func(task baselineQueuedTask,r baselineTaskObservation)(rooteval.Counters,error){
			if !r.Observed||r.Err!=nil||r.Value.ObservedAt!=task.Path{return rooteval.Counters{},errors.New("invalid observation")}
			if seen.Add(1)==399{close(later)}
			return rooteval.Counters{Entries:1,FileObservations:1},nil
		},func(c rooteval.Counters)error{return j.CommitCompleted(c,nil)},time.Second)
	}()
	select{case <-blocked:case <-ctx.Done():t.Fatal("blocked file did not start")}
	select{case <-later:case <-ctx.Done():t.Fatal("adaptive admission serialized other files")}
	close(hold)
	select{case err:=<-done:if err!=nil{t.Fatal(err)};case <-ctx.Done():t.Fatal("baseline did not finish")}
	s:=a.controller.Stats()
	p:=j.Status()
	if s.Busy!=0||s.WorkersPeak<2||s.WorkersPeak>3||s.Records!=400||p.Head!=p.Tail||p.FileObservations!=400{
		t.Fatalf("worker or evidence accounting differs: %+v %+v",s,p)
	}
}
