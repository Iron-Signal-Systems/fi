// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Iron-Signal-Systems/fi/go/internal/adaptivework"
	"github.com/Iron-Signal-Systems/fi/go/internal/config"
	"github.com/Iron-Signal-Systems/fi/go/internal/windows/process"
)

// Both observation and directory discovery share this one producer-local
// controller. The durable queue, publisher and completion ranges are not
// serialized behind it. A permit covers actual source work, never waiting
// for an output channel, journal checkpoint or another producer.
type baselineAdaptiveAdmission struct{
	controller *adaptivework.Controller
	sample adaptivework.Sample
	wake chan struct{}
}

func newBaselineAdaptiveAdmission(settings adaptivework.Settings,sample adaptivework.Sample)(*baselineAdaptiveAdmission,error){
	if sample==nil{return nil,errors.New("FI baseline adaptive CPU sampler missing")}
	c,err:=adaptivework.New(settings)
	if err!=nil{return nil,err}
	return &baselineAdaptiveAdmission{c,sample,make(chan struct{},1)},nil
}

func(a *baselineAdaptiveAdmission)reconcile(now time.Time)adaptivework.Snapshot{
	cpu,valid:=a.sample()
	return a.controller.Reconcile(now,cpu,valid)
}

func(a *baselineAdaptiveAdmission)acquire(ctx context.Context)error{
	if a==nil{return ctx.Err()}
	for{
		if err:=ctx.Err();err!=nil{return err}
		cpu,valid:=a.sample()
		if a.controller.TryStart(time.Now(),cpu,valid){return nil}
		timer:=time.NewTimer(25*time.Millisecond)
		select{
		case <-ctx.Done():timer.Stop();return ctx.Err()
		case <-a.wake:timer.Stop()
		case <-timer.C:
		}
	}
}

func(a *baselineAdaptiveAdmission)finish(records uint64,failed bool)error{
	if a==nil{return nil}
	err:=a.controller.Finish(records,failed)
	select{case a.wake<-struct{}{}:default:}
	return err
}

type baselineAdmissionKey struct{}

func baselineAdmissionFromContext(ctx context.Context)*baselineAdaptiveAdmission{
	a,_:=ctx.Value(baselineAdmissionKey{}).(*baselineAdaptiveAdmission)
	return a
}

func installBaselineProducerJob(value config.Config,settings adaptivework.Settings)error{
	if !value.ProducerResources.Configured(){return nil}
	if err:=settings.Validate();err!=nil{return err}
	if err:=process.InstallProducerCPUJob(settings.MaxCPUPercent);err!=nil{return fmt.Errorf("FI baseline producer CPU job: %w",err)}
	return nil
}

// The service is the hard-cap owner. A spawned baseline worker must inherit
// the verified job; it may never install another nested job or silently run
// uncapped. Direct manual children of an unrelated process fail admission.
func prepareBaselineAdaptiveChild(ctx context.Context,value config.Config,settings adaptivework.Settings,legacyWorkers int)(context.Context,int,error){
	if !value.ProducerResources.Configured(){return ctx,legacyWorkers,nil}
	if err:=settings.Validate();err!=nil{return ctx,0,err}
	sampler,err:=process.NewProducerCPUSampler(settings.MaxCPUPercent)
	if err!=nil{return ctx,0,fmt.Errorf("FI baseline child producer CPU admission: %w",err)}
	a,err:=newBaselineAdaptiveAdmission(settings,sampler.Sample)
	if err!=nil{return ctx,0,err}
	fmt.Printf("FI BASELINE RESOURCE POLICY: adaptive=true workers_min=%d workers_max=%d producer_cpu_max=%d inherited_job=true\n",
		settings.MinWorkers,settings.MaxWorkers,settings.MaxCPUPercent)
	return context.WithValue(ctx,baselineAdmissionKey{},a),settings.MaxWorkers,nil
}
