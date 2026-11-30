// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
    "context"
    "errors"
    "fmt"
    "io"
    "reflect"
    "strconv"
    "syscall"

    "github.com/Iron-Signal-Systems/fi/go/internal/windows/usn"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

// Only failures before any FI source-state mutation are eligible for a
// supervised, bounded-backoff retry. Never apply this marker to a prepared
// segment, fsync failure, custody corruption or broken source identity.
var errUSNTransientSourceRead = errors.New("FI v1 transient native USN query/read failure")

// Only explicit transport/pipe interruption or a timed-out read may be
// retried. An invalid NTFS record, corrupt helper response, missing custody,
// or permission error is NOT a transient read failure.
func retryableUSNTransportError(err error)bool{
    if err==nil{return false}
    if errors.Is(err,usn.ErrMalformedUSNBuffer)||
       errors.Is(err,usn.ErrUnsupportedUSNRecord){
        return false
    }
    var invalid *records.ValidationError
    if errors.As(err,&invalid){return false}
    if errors.Is(err,io.EOF)||errors.Is(err,io.ErrUnexpectedEOF)||
       errors.Is(err,context.DeadlineExceeded){
        return true
    }
    var number syscall.Errno
    if errors.As(err,&number){
        switch number {
        case 2,109,121,231,232,233: // missing/busy/broken/timeout pipe
            return true
        }
    }
    return false
}

func nativeUSNReadError(phase string,err error)error{
    if retryableUSNTransportError(err){
        return fmt.Errorf("%w: FI v1 %s: %w",errUSNTransientSourceRead,phase,err)
    }
    return fmt.Errorf("FI v1 %s: %w",phase,err)
}

// verifyUSNReadBeyondSampledHead handles legitimate growth of a live NTFS
// journal between the first FSCTL_QUERY_USN_JOURNAL and a bounded
// FSCTL_READ_USN_JOURNAL. The read's continuation is allowed to exceed the
// earlier sampled head ONLY after another independent journal query proves
// that same journal has reached it.
//
// A failed or contradictory requery NEVER permits cursor advancement.
// Requery happens only on head growth, not for every hot-path USN read.
func verifyUSNReadBeyondSampledHead(
    ctx context.Context, scopeID, root, durableUSN string,
    sampled records.USNJournalState, batch records.USNReadBatch,
    query captureQuery,
) error {
    oldHead, err := strconv.ParseUint(sampled.NextUSN, 10, 64)
    if err != nil {
        return fmt.Errorf("%w: sampled NTFS journal head invalid: %v", usncapture.ErrConflict, err)
    }
    next, err := strconv.ParseUint(batch.NextUSN, 10, 64)
    if err != nil {
        return fmt.Errorf("%w: NTFS broker continuation invalid: %v", usncapture.ErrConflict, err)
    }
    if next <= oldHead {
        return nil
    }
    if err := ctx.Err(); err != nil {
        return err
    }
    fresh, err := query(ctx, scopeID, root)
    if err != nil {
        return nativeUSNReadError("cannot confirm newly advanced NTFS journal head",err)
    }
    if err := records.ValidateUSNJournalState(fresh); err != nil {
        return fmt.Errorf("%w: renewed NTFS journal state invalid: %v", usncapture.ErrConflict, err)
    }
    if fresh.ScopeID != sampled.ScopeID ||
        fresh.JournalID != sampled.JournalID ||
        fresh.CollectionMethod != sampled.CollectionMethod ||
        !reflect.DeepEqual(fresh.VolumeIdentity, sampled.VolumeIdentity) {
        return fmt.Errorf("%w: NTFS journal identity changed between query and raw read", usncapture.ErrConflict)
    }
    refreshedHead, err := strconv.ParseUint(fresh.NextUSN, 10, 64)
    if err != nil {
        return fmt.Errorf("%w: refreshed NTFS journal head invalid: %v", usncapture.ErrConflict, err)
    }
    if refreshedHead < oldHead || next > refreshedHead {
        return fmt.Errorf("%w: FI v1 USN broker continuation %d is not proved by sampled head %d or refreshed head %d",
            usncapture.ErrConflict, next, oldHead, refreshedHead)
    }
    durable, err := strconv.ParseUint(durableUSN, 10, 64)
    if err != nil {
        return fmt.Errorf("%w: durable USN cursor invalid: %v", usncapture.ErrConflict, err)
    }
    first, err := strconv.ParseUint(fresh.FirstUSN, 10, 64)
    if err != nil {
        return fmt.Errorf("%w: refreshed first USN invalid: %v", usncapture.ErrConflict, err)
    }
    lowest, err := strconv.ParseUint(fresh.LowestValidUSN, 10, 64)
    if err != nil {
        return fmt.Errorf("%w: refreshed lowest valid USN invalid: %v", usncapture.ErrConflict, err)
    }
    if durable < first || (lowest != 0 && durable < lowest) {
        return fmt.Errorf("%w: original FI v1 durable USN %d aged out during journal read (first=%d lowest=%d)",
            usncapture.ErrGap, durable, first, lowest)
    }
    return nil
}
