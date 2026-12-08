// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package main

import (
    "fmt"
    "strconv"
    "strings"
)

// Binary suffixes match existing FI configuration style. Plain decimal
// bytes remain accepted for compatibility. No fractional or zero sizes.
func parseRollingSize(raw string)(uint64,error){
    v:=strings.ToLower(strings.TrimSpace(raw))
    unit:=uint64(1)
    if len(v)>0{
        switch v[len(v)-1]{
        case 'k':unit=1<<10
        case 'm':unit=1<<20
        case 'g':unit=1<<30
        case 't':unit=1<<40
        }
        if unit!=1{v=v[:len(v)-1]}
    }
    n,err:=strconv.ParseUint(v,10,64)
    if err!=nil||n==0||n>uint64(1<<63-1)/unit{return 0,fmt.Errorf("invalid FI rolling size %q; use positive bytes or k/m/g/t suffix",raw)}
    return n*unit,nil
}
