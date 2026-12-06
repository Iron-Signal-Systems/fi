// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package storagebroker

import (
 "context"
 "errors"
 "testing"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
)

func TestRetirementDrainBounds(t *testing.T){
 for _,tc:=range []struct{name string;groups int;bytes uint64;elapsed time.Duration;idleAt,want int;more bool}{
  {"groups",3,100,10*time.Second,0,3,true},
  {"bytes",20,15,10*time.Second,0,2,true},
  {"time",20,100,2*time.Second,0,2,true},
  {"blocked",20,100,10*time.Second,2,2,false},
 }{
  t.Run(tc.name,func(t *testing.T){
   calls:=0
   policy:=config.RetirementSettings{MaxGroupsPerTurn:tc.groups,MaxBytesPerTurn:tc.bytes,MaxTimePerTurn:tc.elapsed}
   more,err:=drainRetirementTurn(context.Background(),policy,func(context.Context)(uint64,bool,error){
    calls++;if calls==tc.idleAt{return 0,false,nil};return 10,true,nil
   },func()time.Time{return time.Unix(int64(calls),0)})
   if err!=nil||more!=tc.more||calls!=tc.want{t.Fatalf("calls=%d more=%v err=%v",calls,more,err)}
  })
 }
}
func TestRetirementDrainErrorStops(t *testing.T){
 p:=config.RetirementSettings{MaxGroupsPerTurn:10,MaxBytesPerTurn:100,MaxTimePerTurn:time.Minute}
 want:=errors.New("proof unavailable")
 calls:=0
 more,err:=drainRetirementTurn(context.Background(),p,func(context.Context)(uint64,bool,error){calls++;return 0,false,want},time.Now)
 if more||!errors.Is(err,want)||calls!=1{t.Fatalf("calls=%d more=%v err=%v",calls,more,err)}
}
