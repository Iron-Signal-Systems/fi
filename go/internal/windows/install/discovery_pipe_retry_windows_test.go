// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import (
    "errors"
    "testing"
    "time"
)

func TestNamedPipeDiscoveryTransientHandoff(t *testing.T) {
    calls, waits := 0, 0
    present, err := retryNamedPipePresence("FI-USN",func(name string)(bool,error){
        if name != "FI-USN" { t.Fatalf("wrong probe target %q",name) }
        calls++
        return calls == 3,nil
    },func(delay time.Duration){
        if delay != brokerPipeDiscoveryDelay { t.Fatalf("unexpected delay %s",delay) }
        waits++
    })
    if err != nil || !present || calls != 3 || waits != 2 {
        t.Fatalf("transient handoff rejected: present=%v err=%v calls=%d waits=%d",present,err,calls,waits)
    }
}

func TestNamedPipeDiscoveryPersistentAbsence(t *testing.T) {
    calls := 0
    present,err := retryNamedPipePresence("FI-USN",func(string)(bool,error){
        calls++
        return false,nil
    },func(time.Duration){})
    if err != nil || present || calls != brokerPipeDiscoveryAttempts {
        t.Fatalf("persistent absence accepted: present=%v err=%v calls=%d",present,err,calls)
    }
}

func TestNamedPipeDiscoveryNativeErrorsFailImmediately(t *testing.T) {
    nativeErr := errors.New("Win32 ERROR_ACCESS_DENIED")
    calls := 0
    present,err := retryNamedPipePresence("FI-USN",func(string)(bool,error){
        calls++
        return false,nativeErr
    },func(time.Duration){t.Fatal("native error must not trigger a retry")})
    if present || !errors.Is(err,nativeErr) || calls != 1 {
        t.Fatalf("native failure masked: present=%v err=%v calls=%d",present,err,calls)
    }
}
