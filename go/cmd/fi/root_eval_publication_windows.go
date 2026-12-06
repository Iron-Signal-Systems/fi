// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//go:build windows

package main

import (
 "context"
 "errors"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/rooteval"
 "github.com/Iron-Signal-Systems/fi/go/internal/runtimeidentity"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

type baselinePublicationKey struct{}
type baselinePublication struct{
 ctx context.Context
 journal *rooteval.Journal
 dir string
 gate func(context.Context)error
 writer *spool.Writer
 legacy func(rooteval.Counters)error
 release func([]spool.ReleasedBatch)error
 task *spool.PreparedTask
 maxAge time.Duration
 split bool
}

func openBaselinePublication(ctx context.Context,j *rooteval.Journal,gate func(context.Context)error)(*baselinePublication,error){
 p:=&baselinePublication{ctx:ctx,journal:j,gate:gate}
 lane,bounded:=baselineLaneFromContext(ctx)
 if !bounded{
  w,commit,err:=openBaselineCheckpoint(ctx,j,gate)
  if err!=nil{return nil,err}
  p.writer,p.legacy=w,commit
  return p,nil
 }
 if lane.taskSpool==nil||lane.publication.BatchMaxAge<=0{return nil,errors.New("FI bounded baseline task publication configuration missing")}
 dir,err:=baselineJournalSpool(ctx,j)
 if err!=nil{return nil,err}
 p.dir,p.maxAge=dir,lane.publication.BatchMaxAge
 p.release=lane.taskSpool.PublishRelease
 exe,err:=runtimeidentity.CurrentExecutable()
 if err!=nil{return nil,err}
 identity:=spool.CollectorIdentity{ExecutablePath:exe.Path,ExecutableSHA256:exe.SHA256}
 if prior:=j.Status().OpenBatch;prior!=(spool.OpenBatchPrefix{}){
  w,final,err:=lane.taskSpool.RecoverCommittedPrefix(prior,identity)
  if err!=nil{return nil,err}
  p.writer=w
  if w==nil{
   if err:=j.CatalogFinalizedOpenBatch(final);err!=nil{return nil,err}
  }
 }
 if p.writer==nil{
  p.writer,err=lane.taskSpool.NewTaskWriter(identity)
  if err!=nil{return nil,err}
 }
 if err:=replayBaselineReleases(dir,j,p.release);err!=nil{return nil,errors.Join(err,p.writer.Abandon())}
 return p,nil
}

func(p *baselinePublication) Context(ctx context.Context)context.Context{
 if p.legacy!=nil{return ctx}
 return context.WithValue(ctx,baselinePublicationKey{},p)
}
func(p *baselinePublication) Append(kind,scope string,payload any)error{
 if p.legacy!=nil{return p.writer.Append(kind,scope,payload)}
 if p.task==nil{return errors.New("FI baseline append outside source task")}
 return p.task.Append(kind,scope,payload)
}
func(p *baselinePublication) BeginTask()error{
 if p.task!=nil||p.split{return errors.New("FI prior baseline task not committed")}
 p.task=p.writer.PrepareTask()
 return nil
}
func(p *baselinePublication) AdmitTask(checkpoint func()error)error{
 if p.task==nil{return errors.New("FI source task was not prepared")}
 fits,err:=p.writer.CanAppendTask(p.task)
 if err!=nil&&!errors.Is(err,spool.ErrTaskExceedsBatch){return err}
 split:=errors.Is(err,spool.ErrTaskExceedsBatch)
 reason,err:=p.writer.TaskBatchClosure(time.Now(),p.maxAge)
 if err!=nil{return err}
 if !fits||reason!=spool.BatchRemainOpen{
  if err:=checkpoint();err!=nil{return err}
  if err:=p.Seal();err!=nil{return err}
 }
 if split{
  if err:=p.writer.AppendTaskSplit(p.task);err!=nil{return err}
  p.split=true
 }else if err:=p.writer.AppendTask(p.task);err!=nil{return err}
 p.task=nil
 return nil
}
func(p *baselinePublication) Commit(counts rooteval.Counters)error{
 if p.legacy!=nil{return p.legacy(counts)}
 if p.split{
  if counts.Entries!=1{return errors.New("FI split task checkpoint must own exactly one source task")}
  if err:=commitBaselineFinalized(p.ctx,p.journal,p.dir,p.writer,p.gate,counts,p.release);err!=nil{return err}
  p.split=false
  return nil
 }
 prefix,ok,err:=p.writer.SyncOpenPrefix()
 if err!=nil{return err}
 if !ok{return errors.New("FI baseline checkpoint lacks task evidence")}
 return p.journal.CommitOpenBatch(counts,prefix)
}

// Seal can only close evidence already committed to the source journal.
func(p *baselinePublication) Seal()error{
 if p.split{return errors.New("FI split task requires complete checkpoint before closure")}
 prefix,ok,err:=p.writer.SyncOpenPrefix()
 if err!=nil{return err}
 if !ok{
  if p.journal.Status().OpenBatch!=(spool.OpenBatchPrefix{}){return errors.New("FI committed batch missing from writer")}
  return nil
 }
 if prefix!=p.journal.Status().OpenBatch{return errors.New("FI batch closure exceeds durable source checkpoint")}
 if err:=p.writer.Flush();err!=nil{return err}
 all:=p.writer.FinalizedBatches()
 if len(all)!=1{return errors.New("FI unexpected baseline closure membership")}
 if err:=p.journal.CatalogFinalizedOpenBatch(all[0]);err!=nil{return err}
 b:=all[0]
 member,err:=baselineReleaseMember(p.dir,rooteval.Batch{ManifestPath:b.ManifestPath,ManifestSHA256:b.ManifestSHA256,DataSHA256:b.Manifest.DataSHA256,RecordCount:b.Manifest.RecordCount})
 if err!=nil{return err}
 if p.release==nil{return errors.New("FI bounded batch release authority missing")}
 if err:=p.release([]spool.ReleasedBatch{member});err!=nil{return err}
 return p.writer.ForgetFinalizedBatches(1)
}
func(p *baselinePublication) Close()error{
 if p.legacy==nil&&(p.task!=nil||p.split||p.journal.Status().OpenBatch!=(spool.OpenBatchPrefix{})){
  return errors.New("FI baseline close before durable source completion")
 }
 return p.writer.Close()
}
func(p *baselinePublication) Abandon()error{return p.writer.Abandon()}
