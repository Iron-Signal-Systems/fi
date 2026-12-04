// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import (
 "context"
 "time"
)

// IsCapacityDenial recognizes only explicit, non-mutating reservation
// denials. Do not retry a joined error containing an ambiguous write,
// cleanup failure, poisoned authority, or unknown accounting result.
func IsCapacityDenial(err error)bool{
 if err==nil{return false}
 if err==ErrWorkingCapacity||err==ErrVolumeReserve{return true}
 if multi,ok:=err.(interface{Unwrap()[]error});ok{
  children:=multi.Unwrap()
  if len(children)==0{return false}
  for _,child:=range children{if !IsCapacityDenial(child){return false}}
  return true
 }
 if one,ok:=err.(interface{Unwrap()error});ok{return IsCapacityDenial(one.Unwrap())}
 return false
}

func WaitCapacityRetry(ctx context.Context)error{
 if ctx==nil{return ErrAccountingAccess}
 timer:=time.NewTimer(250*time.Millisecond)
 defer timer.Stop()
 select{case <-ctx.Done():return ctx.Err();case <-timer.C:return ctx.Err()}
}

// RetryCapacityDenial must be called outside storage locks/guards, and only
// for a replay-safe operation whose reservation denial precedes mutation.
func RetryCapacityDenial(ctx context.Context,attempt func()error)error{
 if ctx==nil||attempt==nil{return ErrAccountingAccess}
 for{
  if err:=ctx.Err();err!=nil{return err}
  err:=attempt()
  if !IsCapacityDenial(err){return err}
  if err:=WaitCapacityRetry(ctx);err!=nil{return err}
 }
}
