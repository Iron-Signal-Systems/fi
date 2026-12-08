// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build freebsd

package transportreceiver

import (
    "errors"
    "golang.org/x/sys/unix"
)
func rollingAvailableBytes(roots ...string)(uint64,error){
    if len(roots)==0{return 0,errors.New("rolling disk: no roots")}
    available:=^uint64(0)
    for _,root:=range roots{
        var st unix.Statfs_t
        if err:=unix.Statfs(root,&st);err!=nil{return 0,err}
        if st.Bavail<=0{return 0,nil}
        blocks,size:=uint64(st.Bavail),uint64(st.Bsize)
        if size==0||blocks>^uint64(0)/size{return 0,errors.New("rolling disk: invalid free-space counters")}
        if n:=blocks*size;n<available{available=n}
    }
    return available,nil
}
