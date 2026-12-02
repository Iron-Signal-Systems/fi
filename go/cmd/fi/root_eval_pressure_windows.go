// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package main

import (
    "context"
    "errors"
)

// Development acceptance deliberately measures native Windows scheduling.
// No FI CPU cap, shared job, background-priority demotion or per-read sleep.
// Keep cancellation at every existing durable queue and NTFS I/O boundary.
func baselineCPUOnlyGate(ctx context.Context)error{
    if ctx==nil{return errors.New("FI baseline context missing")}
    return ctx.Err()
}
