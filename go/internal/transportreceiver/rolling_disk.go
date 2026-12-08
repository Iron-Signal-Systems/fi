// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build !windows

package transportreceiver

import (
    "errors"
    "fmt"
    "sync"
)

// Reserve original logical bytes plus conservative metadata allowance
// before authorizing fresh payload. Reservations cover all active sessions.
// Sampling current free space AND reserving active full sizes may double
// count partially written data; intentionally conservative for this test
// candidate. This is not a ZFS quota or an external-writer guarantee.
const rollingDiskMetadataReserve=17<<20
type rollingDiskStats struct{available,reserved,holds,unavailable uint64}
type rollingDiskGuard struct{
    mu sync.Mutex
    floor uint64
    read func()(uint64,error)
    stats rollingDiskStats
}
func newRollingDiskGuard(floor uint64,read func()(uint64,error))*rollingDiskGuard{
    return &rollingDiskGuard{floor:floor,read:read}
}
func(g *rollingDiskGuard)reserve(n uint64)(func(),error){
    if g==nil||g.read==nil||g.floor==0||n==0||n>^uint64(0)-rollingDiskMetadataReserve{return nil,errors.New("rolling disk: invalid reservation")}
    n+=rollingDiskMetadataReserve
    g.mu.Lock()
    defer g.mu.Unlock()
    free,err:=g.read()
    if err!=nil{g.stats.unavailable++;return nil,fmt.Errorf("rolling disk: cannot measure available space: %w",err)}
    g.stats.available=free
    if free<g.floor||g.stats.reserved>free-g.floor||n>free-g.floor-g.stats.reserved{
        g.stats.holds++
        return nil,errors.New("rolling disk: free-space floor would be exceeded; sender retains batch")
    }
    g.stats.reserved+=n
    var once sync.Once
    return func(){once.Do(func(){g.mu.Lock();g.stats.reserved-=n;g.mu.Unlock()})},nil
}
func(g *rollingDiskGuard)snapshot()rollingDiskStats{
    g.mu.Lock();defer g.mu.Unlock()
    return g.stats
}
