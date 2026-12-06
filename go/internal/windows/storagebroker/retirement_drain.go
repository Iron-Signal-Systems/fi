// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package storagebroker

import (
 "context"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
)

// The step owns a single guarded authority transaction. Stop on
// backpressure or error; do not busy-poll an incomplete custody proof.
func drainRetirementTurn(ctx context.Context,policy config.RetirementSettings,step func(context.Context)(uint64,bool,error),now func()time.Time)(bool,error){
 started:=now()
 var total uint64
 worked:=false
 for i:=0;i<policy.MaxGroupsPerTurn;i++{
  if err:=ctx.Err();err!=nil{return false,err}
  n,advanced,err:=step(ctx)
  if err!=nil{return false,err}
  if !advanced&&n==0{return false,nil}
  worked=true
  if n>=policy.MaxBytesPerTurn-total{return true,nil}
  total+=n
  if now().Sub(started)>=policy.MaxTimePerTurn{return true,nil}
 }
 return worked,nil
}
