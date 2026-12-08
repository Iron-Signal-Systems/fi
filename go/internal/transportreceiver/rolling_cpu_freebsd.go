// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build freebsd

package transportreceiver

import (
    "encoding/binary"
    "fmt"
    "golang.org/x/sys/unix"
)

// Host-wide ticks include other jails and PostgreSQL. Same FreeBSD
// kern.cp_time interpretation used by C1 SQL growth policy.
func readRollingHostCPU()(rollingCPUTicks,error){
    raw,err:=unix.SysctlRaw("kern.cp_time")
    if err!=nil{return rollingCPUTicks{},err}
    var t [5]uint64
    switch len(raw){
    case 40:
        for i:=range t{t[i]=binary.NativeEndian.Uint64(raw[i*8:])}
    case 20:
        for i:=range t{t[i]=uint64(binary.NativeEndian.Uint32(raw[i*4:]))}
    default:return rollingCPUTicks{},fmt.Errorf("unexpected kern.cp_time width %d",len(raw))
    }
    return rollingCPUTicks{busy:t[0]+t[1]+t[2]+t[3],idle:t[4]},nil
}
