// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package transportsender

import (
 "context"
 "errors"
 "os"
 "path/filepath"
 "sync/atomic"
 "testing"
 "time"
)

func TestPoolLaneAdmissionWaitsIndependentlyBeforeEitherWorker(t *testing.T){
 root:=t.TempDir()
 pool:=filepath.Join(root,"pool")
 if err:=os.Mkdir(pool,0700);err!=nil{t.Fatal(err)}
 var lanes []IndependentPoolLane
 for _,id:=range []string{"usn","collector"}{
  l:=IndependentPoolLane{ID:id,Spool:filepath.Join(root,id,"spool"),ClaimRoot:filepath.Join(root,id,"claims")}
  for _,p:=range []string{l.Spool,l.ClaimRoot,filepath.Join(root,id,"release")}{if err:=os.MkdirAll(p,0700);err!=nil{t.Fatal(err)}}
  lanes=append(lanes,l)
 }
 ctx,cancel:=context.WithCancel(context.Background())
 defer cancel()
 waiting,peer:=make(chan struct{}),make(chan struct{})
 var calls atomic.Int32
 done:=make(chan error,1)
 c:=IndependentPoolSchedule{Pool:pool,SourceID:"source",MaxPoolBytes:1<<20,MaxGenerationBytes:1<<20,RolloverInterval:time.Hour,PollInterval:time.Millisecond,RetryBackoff:time.Millisecond,DeliveryWorkers:4,Lanes:lanes,
  AdmitLane:func(ctx context.Context,l IndependentPoolLane)error{
   calls.Add(1)
   if l.ID=="usn"{close(waiting);<-ctx.Done();return ctx.Err()}
   close(peer);return nil
  },
  Seal:func(context.Context,IndependentPoolLane)(TransportGeneration,error){return TransportGeneration{},errors.New("unexpected seal")},
  Deliver:func(context.Context,IndependentPoolWork)error{return errors.New("unexpected delivery")},
  Retryable:func(error)bool{return false},Report:func(_, _ string,err error){t.Error(err)},
 }
 go func(){done<-RunIndependentPoolSchedule(ctx,c)}()
 for _,ch:=range []chan struct{}{waiting,peer}{select{case <-ch:case <-time.After(5*time.Second):t.Fatal("lane admission blocked peer")}}
 if calls.Load()!=2{t.Fatal("admission invoked more than once per lane")}
 cancel()
 select{case err:=<-done:if !errors.Is(err,context.Canceled){t.Fatal(err)};case <-time.After(5*time.Second):t.Fatal("admission did not stop")}
}
