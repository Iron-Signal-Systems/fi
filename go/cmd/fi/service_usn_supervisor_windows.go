// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import(
 "context"
 "errors"
 "fmt"
)

type serviceUSNSourceWorkerExit struct{
 Name string
 ScopeID string
 Err error
}

// A failed downstream observation or processing lane must NEVER cancel the
// original raw capture source. Each failure is durably reported by lane, while
// other workers continue with their own immutable source cursors.
func superviseUSNSourceLanes(ctx context.Context,count int,
 exits <-chan serviceUSNSourceWorkerExit,
 appendRecord serviceAppendRecordFunc)error{
 if ctx==nil||count<=0||exits==nil||appendRecord==nil{
  return errors.New("FI independent source supervisor requires explicit worker and telemetry authority")
 }
 active:=count
 var failures error
 for active>0{
  select{
  case result:=<-exits:
   active--
   if ctx.Err()!=nil{continue}
   failure:=result.Err
   if failure==nil{failure=errors.New("FI source lane unexpectedly exited while service running")}
   if result.Name==""||result.ScopeID==""{
    failure=errors.Join(failure,errors.New("FI source lane identity missing"))
   }
   if err:=appendRecord(serviceRuntimeRecord{
    Version:serviceRuntimeVersion,RecordKind:"USNSourceLaneStopped",
    ObservedAt:serviceNow(),ScopeID:result.ScopeID,
    Outcome:serviceOutcomeFailed,
    Error:fmt.Sprintf("lane=%s; %v; other source lanes continue independently",result.Name,failure),
   });err!=nil{
    failure=errors.Join(failure,fmt.Errorf("persist FI source lane failure: %w",err))
   }
   failures=errors.Join(failures,failure)
  case <-ctx.Done():
   for active>0{<-exits;active--}
   return nil
  }
 }
 return failures
}
