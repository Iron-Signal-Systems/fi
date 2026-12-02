// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

import (
 "context"
 "errors"
 "testing"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/adaptivework"
)

func TestAdaptivePublicationIntervalsRejectInvalidAuthority(t *testing.T){
 c,err:=adaptivework.New(adaptivework.DefaultSettings())
 if err!=nil{t.Fatal(err)}
 sample:=func()(float64,bool){return 0,true}
 if _,err:=BuildAdaptivePublicationIntervals(context.Background(),nil,nil,nil,sample);err==nil{t.Fatal("missing controller accepted")}
 ctx,cancel:=context.WithCancel(context.Background())
 cancel()
 if _,err:=BuildAdaptivePublicationIntervals(ctx,nil,nil,c,sample);!errors.Is(err,context.Canceled){t.Fatal(err)}
 if got,err:=BuildAdaptivePublicationIntervals(context.Background(),nil,nil,c,sample);err!=nil||len(got)!=0{t.Fatalf("empty group: %v %v",got,err)}
 ctx,cancel=context.WithTimeout(context.Background(),time.Second)
 defer cancel()
 if got,err:=BuildAdaptivePublicationIntervals(ctx,[]Segment{{}},nil,c,sample);err==nil||got!=nil{t.Fatal("invalid source returned partial membership")}
 if c.Stats().Busy!=0{t.Fatal("failed projection leaked admission")}
}
