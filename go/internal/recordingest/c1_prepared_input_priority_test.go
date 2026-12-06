//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import "testing"

func TestC1PreparedInputPriorityOverIdleFlush(t *testing.T){
    incoming:=make(chan privateParallelLine,1)
    if _,_,ready:=privateC1PreparedInputReady(incoming);ready{
        t.Fatal("empty input incorrectly suppressed inactivity handling")
    }
    incoming<-privateParallelLine{ordinal:7}
    if line,ok,ready:=privateC1PreparedInputReady(incoming);!ready||!ok||line.ordinal!=7{
        t.Fatal("ready signed record lost to idle timer")
    }
    close(incoming)
    if _,ok,ready:=privateC1PreparedInputReady(incoming);!ready||ok{
        t.Fatal("EOF must take priority over timer drain")
    }
}
