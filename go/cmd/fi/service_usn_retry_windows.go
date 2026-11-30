// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
    "context"
    "errors"
    "fmt"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

// runUSNSourceWithRetry supervises ONE already-owned NTFS source worker.
// The outer volume supervisor retains the exclusive kernel capture owner,
// Store and verified native custody state across retries. No second writer,
// cursor rebasing, journal creation or reinitialization occurs.
//
// Only a failure identified at the query/raw-read boundary is retryable.
// Prepared-custody, write/commit, continuity and identity failures stop this
// source lane without silently clearing the error. Other NTFS lanes continue.
func runUSNSourceWithRetry(
    ctx context.Context, scope string,
    run func(context.Context)error,
    record serviceAppendRecordFunc,
    durable func()(string,string),
)error {
    if ctx==nil||scope==""||run==nil||record==nil||durable==nil{
        return errors.New("FI v1 raw source retry supervisor requires verified worker, state and reporter")
    }
    const maximumDelay=30*time.Second
    delay:=time.Second
    attempt:=0
    for {
        if err:=ctx.Err();err!=nil{return nil}
        err:=run(ctx)
        if ctx.Err()!=nil{return nil}
        if err==nil{
            return errors.New("FI v1 raw source worker returned unexpectedly without shutdown")
        }
        // Even a retryable query/read error cannot take precedence over
        // original source-corruption and retention signals.
        if !errors.Is(err,errUSNTransientSourceRead)||
            errors.Is(err,usncapture.ErrGap)||
            errors.Is(err,usncapture.ErrConflict)||
            errors.Is(err,usncapture.ErrCorrupt){
            return err
        }
        attempt++
        capture,processed:=durable()
        if e:=record(serviceRuntimeRecord{
            Version:serviceRuntimeVersion,RecordKind:"USNSourceLaneRetrying",
            ObservedAt:serviceNow(),Outcome:serviceOutcomePartial,
            ScopeID:scope,CaptureNextUSN:capture,ProcessedNextUSN:processed,
            Error:fmt.Sprintf("attempt=%d backoff=%s; transient native source read; original cursor preserved: %v",attempt,delay,err),
        });e!=nil{
            return fmt.Errorf("cannot durably report FI source recovery attempt: %w",e)
        }
        timer:=time.NewTimer(delay)
        select{
        case <-ctx.Done():
            if !timer.Stop(){<-timer.C}
            return nil
        case <-timer.C:
        }
        // Every attempt re-enters the source worker from the current owned
        // Store cursor and its same native FI-only deferral state. The worker
        // independently verifies the journal before opening another read.
        if delay<maximumDelay {
            delay*=2
            if delay>maximumDelay{delay=maximumDelay}
        }
    }
}
