// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package adaptivework

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Sample is provided by a process-level CPU sampler. Each producer owns
// its own sampler and controller; a stale/invalid sample must be marked
// invalid by the owner. No shared system-wide limiter is used.
type Sample func() (percent float64, valid bool)

type result[T any] struct {
	index int
	value T
	err error
}

// MapOrdered processes one bounded, immutable group. Only admitted work
// gets a goroutine. Results preserve source ordinal irrespective of
// completion order. Failure or cancellation returns no partial output;
// all admitted operations are joined before returning. The caller owns
// the durable checkpoint and may retry the same input group.
func MapOrdered[T any,R any](ctx context.Context,c *Controller,sample Sample,
	input []T,work func(context.Context,T)(R,error))([]R,error){
	if ctx==nil||c==nil||sample==nil||work==nil{return nil,errors.New("adaptive group requires context, controller, CPU sampler and work")}
	if err:=ctx.Err();err!=nil{return nil,err}
	out:=make([]R,len(input))
	if len(input)==0{return out,nil}
	run,cancel:=context.WithCancel(ctx)
	defer cancel()
	done:=make(chan result[R],MaxWorkers)
	timer:=time.NewTicker(25*time.Millisecond)
	defer timer.Stop()
	next,active,completed:=0,0,0
	var failure error
	for completed<len(input)&&failure==nil{
		if err:=ctx.Err();err!=nil{failure=err;break}
		for next<len(input)&&active<MaxWorkers{
			if err:=run.Err();err!=nil{failure=err;break}
			cpu,valid:=sample()
			if !c.TryStart(time.Now(),cpu,valid){break}
			i:=next
			next++
			active++
			go func(){
				value,err:=work(run,input[i])
				count:=uint64(0)
				if err==nil{count=1}
				if finishErr:=c.Finish(count,err!=nil);finishErr!=nil{err=errors.Join(err,finishErr)}
				done<-result[R]{i,value,err}
			}()
		}
		if failure!=nil{break}
		select{
		case <-ctx.Done():failure=ctx.Err()
		case r:=<-done:
			active--
			completed++
			if r.err!=nil{failure=fmt.Errorf("adaptive input ordinal %d: %w",r.index,r.err);break}
			out[r.index]=r.value
		case <-timer.C:
			cpu,valid:=sample()
			c.Reconcile(time.Now(),cpu,valid)
		}
	}
	if failure!=nil{
		cancel()
		for active>0{<-done;active--}
		return nil,failure
	}
	if err:=ctx.Err();err!=nil{return nil,err}
	return out,nil
}
