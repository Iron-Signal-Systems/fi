// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
    "context"
    "errors"
    "fmt"
    "os"
    "time"

    "golang.org/x/sys/windows/svc"
)

// FICollector and FISender are separate automatic SCM services. The sender
// can start before the collector finishes its ORIGINAL protected first-start
// source seed. Absence means START_PENDING with explicit bounded retries,
// never Running. A corrupt/foreign seed is terminal and never retried into
// invented authority. Stop/Shutdown remains responsive during the wait.
func awaitFirstReleaseSenderNativeReady(
    ctx context.Context,config senderConfig,
    requests <-chan svc.ChangeRequest,statuses chan<- svc.Status,
    inspect func(senderConfig)error, poll,maxWait time.Duration,
)(bool,error){
    if ctx==nil||inspect==nil||poll<=0||maxWait<=0||statuses==nil{
        return false,errors.New("FI first-release sender startup admission requires bounded authority")
    }
    timer:=time.NewTimer(maxWait)
    defer timer.Stop()
    ticker:=time.NewTicker(poll)
    defer ticker.Stop()
    checkpoint:=uint32(1)
    var last error
    for{
        if err:=ctx.Err();err!=nil{return false,err}
        if err:=inspect(config);err==nil{return false,nil
        }else if !errors.Is(err,os.ErrNotExist){
            return false,fmt.Errorf("FI sender original native source evidence is not acceptable: %w",err)
        }else{last=err}
        statuses<-svc.Status{State:svc.StartPending,CheckPoint:checkpoint,WaitHint:15000}
        checkpoint++
        select{
        case <-ctx.Done():return false,ctx.Err()
        case <-timer.C:
            return false,fmt.Errorf("FI native source bootstrap did not establish original custody before sender start timeout: %w",last)
        case request,open:=<-requests:
            if !open||request.Cmd==svc.Stop||request.Cmd==svc.Shutdown{
                statuses<-svc.Status{State:svc.StopPending}
                return true,nil
            }
            if request.Cmd==svc.Interrogate{
                statuses<-svc.Status{State:svc.StartPending,CheckPoint:checkpoint,WaitHint:15000}
            }
        case <-ticker.C:
        }
    }
}
