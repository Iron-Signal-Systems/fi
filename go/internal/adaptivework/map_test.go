// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package adaptivework

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestMapOrderedExactResults(t *testing.T){
	c,_:=New(DefaultSettings())
	in:=make([]int,64)
	for i:=range in{in[i]=i}
	got,err:=MapOrdered(context.Background(),c,func()(float64,bool){return 5,true},in,
		func(ctx context.Context,i int)(int,error){
			if i%4==0{time.Sleep(time.Millisecond)}
			return i*2,nil
		})
	if err!=nil||len(got)!=len(in){t.Fatalf("map: %v",err)}
	for i,v:=range got{if v!=i*2{t.Fatalf("ordinal %d: %d",i,v)}}
	if s:=c.Stats();s.Records!=64||s.Busy!=0||s.WorkersPeak>16{t.Fatalf("%+v",s)}
}

func TestMapOrderedErrorJoinsAdmittedWork(t *testing.T){
	c,_:=New(DefaultSettings())
	fail:=errors.New("source error")
	got,err:=MapOrdered(context.Background(),c,func()(float64,bool){return 0,true},[]int{0,1,2,3},
		func(ctx context.Context,i int)(int,error){
			if i==0{return 0,fail}
			<-ctx.Done()
			return 0,ctx.Err()
		})
	if got!=nil||!errors.Is(err,fail)||c.Stats().Busy!=0{t.Fatalf("output %v error %v stats %+v",got,err,c.Stats())}
}

func TestMapOrderedCPUWaitAndCancellation(t *testing.T){
	c,_:=New(DefaultSettings())
	ctx,cancel:=context.WithTimeout(context.Background(),40*time.Millisecond)
	defer cancel()
	got,err:=MapOrdered(ctx,c,func()(float64,bool){return 75,true},[]int{1},
		func(context.Context,int)(int,error){t.Error("work admitted above cap");return 0,nil})
	if got!=nil||!errors.Is(err,context.DeadlineExceeded)||c.Stats().Completed!=0{t.Fatalf("%v %v %+v",got,err,c.Stats())}
}
