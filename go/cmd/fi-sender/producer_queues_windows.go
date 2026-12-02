// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
 "context"
 "errors"
 "fmt"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

type producerQueue struct {
 id ficustody.ProducerID
 cfg senderConfig
}

func independentProducerQueues(base senderConfig, layout ficustody.IndependentLayout)([]producerQueue,error){
 if base.SourceID==""||layout.Root()==""{return nil,errors.New("independent sender requires source identity and custody root")}
 out:=make([]producerQueue,0,3)
 for _,id:=range ficustody.ProducerIDs(){
  p,err:=layout.Producer(id)
  if err!=nil{return nil,err}
  cfg:=base
  cfg.SpoolDir=p.Spool
  cfg.StageDir=p.SenderStage
  out=append(out,producerQueue{id:id,cfg:cfg})
 }
 return out,nil
}

// This supervisor is an integration primitive, NOT wired into the legacy
// single-spool startup. Activation requires native per-lane ACL/recovery
// admission and the new installer. Each lane fail-stops independently;
// an operator can investigate its evidence without stopping healthy lanes.
// SCM cancellation joins every active lane. No hidden automatic replay.
func superviseIndependentProducerQueues(ctx context.Context, queues []producerQueue,
 run func(context.Context,senderConfig)error,
 report func(ficustody.ProducerID,error)error)error{
 if ctx==nil||len(queues)!=3||run==nil||report==nil{return errors.New("independent sender requires three exact producer queues and diagnostics")}
 ids:=map[ficustody.ProducerID]bool{}
 spools:=map[string]bool{}
 stages:=map[string]bool{}
 for _,q:=range queues{
  switch q.id{
  case ficustody.ServerProducer,ficustody.GovernedProducer,ficustody.USNProducer:
  default:return errors.New("unknown sender producer")
  }
  if ids[q.id]||q.cfg.SpoolDir==""||q.cfg.StageDir==""||spools[q.cfg.SpoolDir]||stages[q.cfg.StageDir]{return errors.New("duplicate or missing sender producer namespace")}
  ids[q.id]=true;spools[q.cfg.SpoolDir]=true;stages[q.cfg.StageDir]=true
 }
 type result struct{id ficustody.ProducerID;err error}
 done:=make(chan result,len(queues))
 for _,q:=range queues{
  go func(q producerQueue){done<-result{q.id,run(ctx,q.cfg)}}(q)
 }
 var failures error
 for remaining:=len(queues);remaining>0;remaining--{
  r:=<-done
  if ctx.Err()!=nil&&r.err==nil{continue}
  if r.err==nil{r.err=errors.New("producer transport exited unexpectedly")}
  if ctx.Err()!=nil&&errors.Is(r.err,context.Canceled){continue}
  failures=errors.Join(failures,fmt.Errorf("sender producer %s fail-stopped: %w",r.id,r.err),report(r.id,r.err))
 }
 return failures
}
