// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
    "context"
    "errors"
    "fmt"
    "time"
)

type serviceUSNSourceWorkerExit struct {
    Name string
    ScopeID string
    Err error
}

// The supervisor preserves independent per-volume lanes. A permanently
// stopped raw source must remain visibly degraded while the other sources
// continue; SCM Running alone is never evidence of complete NTFS coverage.
func superviseUSNSourceLanes(
    ctx context.Context,count int,
    exits <-chan serviceUSNSourceWorkerExit,
    appendRecord serviceAppendRecordFunc,
)error{
    return superviseUSNSourceLanesWithHeartbeat(
        ctx,count,exits,appendRecord,time.Minute)
}

func superviseUSNSourceLanesWithHeartbeat(
    ctx context.Context,count int,
    exits <-chan serviceUSNSourceWorkerExit,
    appendRecord serviceAppendRecordFunc,
    heartbeat time.Duration,
)error{
    if ctx==nil||count<=0||exits==nil||appendRecord==nil||heartbeat<=0{
        return errors.New("FI independent source supervisor requires explicit workers, health reporting and heartbeat")
    }
    active:=count
    var failures error
    type laneIdentity struct{ scope,name string }
    stopped:=make(map[laneIdentity]error)
    ticker:=time.NewTicker(heartbeat)
    defer ticker.Stop()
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
            stopped[laneIdentity{result.ScopeID,result.Name}]=failure
            if err:=appendRecord(serviceRuntimeRecord{
                Version:serviceRuntimeVersion,RecordKind:"USNSourceLaneStopped",
                ObservedAt:serviceNow(),ScopeID:result.ScopeID,
                Outcome:serviceOutcomeFailed,
                Error:fmt.Sprintf("lane=%s; %v; other source lanes continue independently",result.Name,failure),
            });err!=nil{
                failure=errors.Join(failure,fmt.Errorf("persist FI source lane failure: %w",err))
            }
            failures=errors.Join(failures,failure)
        case <-ticker.C:
            // Any failed lane remains visibly degraded while peers run.
            // Keep separate identities for multiple failures in one volume.
            for lane,failure:=range stopped{
                if err:=appendRecord(serviceRuntimeRecord{
                    Version:serviceRuntimeVersion,RecordKind:"USNSourceLaneUnhealthy",
                    ObservedAt:serviceNow(),ScopeID:lane.scope,Outcome:serviceOutcomeFailed,
                    Error:fmt.Sprintf("lane=%s still stopped; no source cursor reset or invented recovery: %v",lane.name,failure),
                });err!=nil{
                    return errors.Join(failures,fmt.Errorf("persist durable FI source outage heartbeat: %w",err))
                }
            }
        case <-ctx.Done():
            for active>0{<-exits;active--}
            return nil
        }
    }
    // The final worker exit may win the select against cancellation.
    // A requested SCM shutdown must not return historical lane failures.
    if ctx.Err()!=nil{return nil}
    return failures
}
