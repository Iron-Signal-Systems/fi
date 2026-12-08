// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build !windows

package transportreceiver

import(
    "errors"
    "testing"
    "time"
)
func TestRollingCPUGrowthThreshold(t *testing.T){
    ticks:=rollingCPUTicks{100,100}
    var readErr error
    p:=newRollingCPUPolicy(85,func()(rollingCPUTicks,error){return ticks,readErr})
    now:=p.sampled
    if p.allow(now){t.Fatal("growth with no valid delta")}
    ticks=rollingCPUTicks{185,115}
    now=now.Add(time.Second)
    if p.allow(now){t.Fatal("growth at 85 percent")}
    ticks=rollingCPUTicks{225,175}
    now=now.Add(time.Second)
    if !p.allow(now){t.Fatal("low CPU growth denied")}
    readErr=errors.New("unavailable")
    now=now.Add(time.Second)
    if p.allow(now){t.Fatal("growth without host CPU")}
    readErr=nil
    ticks=rollingCPUTicks{1,1}
    now=now.Add(time.Second)
    if p.allow(now){t.Fatal("growth on rebaseline")}
    ticks=rollingCPUTicks{2,10}
    now=now.Add(time.Second)
    if !p.allow(now){t.Fatal("growth not restored")}
    s:=p.snapshot()
    if !s.valid||s.unavailable!=1||s.holds!=4{t.Fatalf("stats: %+v",s)}
}
