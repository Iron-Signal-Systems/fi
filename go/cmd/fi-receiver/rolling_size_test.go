// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package main

import "testing"

func TestParseRollingSize(t *testing.T){
    for _,tc:=range []struct{raw string;want uint64}{{"1g",1<<30},{"512m",512<<20},{" 5T ",5<<40},{"1024",1024},{"1k",1024}}{
        got,err:=parseRollingSize(tc.raw)
        if err!=nil||got!=tc.want{t.Fatalf("%q: %d %v",tc.raw,got,err)}
    }
    for _,raw:=range []string{"","0","0g","-1m","1.5g","1x","m","1 g","8388608t","9223372036854775808"}{
        if _,err:=parseRollingSize(raw);err==nil{t.Fatalf("invalid size accepted: %q",raw)}
    }
}
