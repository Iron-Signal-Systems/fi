//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
package recordingest

import "testing"

func TestC1RuntimeIndependentCapacity(t *testing.T){
    for _,tc:=range []struct{parse func(string)(int,error); raw string; want int}{
        {c1RuntimeP5WorkerMax,"",32},{c1RuntimeP5WorkerMax,"16",16},{c1RuntimeP5WorkerMax,"2",2},
        {c1RuntimeSQLQueueMax,"",64},{c1RuntimeSQLQueueMax,"128",128},{c1RuntimeSQLQueueMax,"1",1},
    }{
        got,err:=tc.parse(tc.raw)
        if err!=nil||got!=tc.want{t.Fatalf("capacity %q=%d, %v; want %d",tc.raw,got,err,tc.want)}
    }
    for _,raw:=range []string{"1","33","-1","bad"}{if _,err:=c1RuntimeP5WorkerMax(raw);err==nil{t.Fatalf("accepted P5 cap %q",raw)}}
    for _,raw:=range []string{"0","1025","-1","bad"}{if _,err:=c1RuntimeSQLQueueMax(raw);err==nil{t.Fatalf("accepted SQL queue cap %q",raw)}}
}
