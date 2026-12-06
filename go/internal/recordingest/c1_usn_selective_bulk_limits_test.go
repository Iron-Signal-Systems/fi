//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import "testing"

func TestC1SelectiveBulkCapacity(t *testing.T){
    for _,name:=range []string{"FI_C1_SELECTIVE_MAX_ROWS","FI_C1_SELECTIVE_MAX_SIGNED_BYTES",
        "FI_C1_SELECTIVE_MAX_PARAMETER_BYTES","FI_C1_SELECTIVE_MAX_TRIGGERS"}{
        t.Setenv(name,"")
    }
    l,err:=c1SelectiveLimits()
    if err!=nil{t.Fatal(err)}
    if l.rows!=8192||l.signedBytes!=32<<20||l.parameterBytes!=32<<20||l.triggers!=262144{
        t.Fatalf("unexpected default capacity: %+v",l)
    }
    if l.full(8191,0,0,1,1)||l.full(1,l.signedBytes-1,l.triggers-1,1,1){
        t.Fatal("group flushed before exact capacity")
    }
    if !l.full(8192,0,0,1,1)||!l.full(1,l.signedBytes,0,1,1)||
        !l.full(1,0,l.triggers,1,1){
        t.Fatal("group exceeded an independent bound")
    }
    t.Setenv("FI_C1_SELECTIVE_MAX_ROWS","4096")
    t.Setenv("FI_C1_SELECTIVE_MAX_SIGNED_BYTES","16777216")
    t.Setenv("FI_C1_SELECTIVE_MAX_PARAMETER_BYTES","8388608")
    t.Setenv("FI_C1_SELECTIVE_MAX_TRIGGERS","131072")
    l,err=c1SelectiveLimits()
    if err!=nil||l.rows!=4096||l.signedBytes!=16<<20||l.parameterBytes!=8<<20||l.triggers!=131072{
        t.Fatalf("configured capacity not honored: %+v %v",l,err)
    }
    t.Setenv("FI_C1_SELECTIVE_MAX_TRIGGERS","65535")
    if _,err:=c1SelectiveLimits();err==nil{t.Fatal("bound smaller than valid singleton trigger vector accepted")}
    t.Setenv("FI_C1_SELECTIVE_MAX_TRIGGERS","262144")
    t.Setenv("FI_C1_SELECTIVE_MAX_ROWS","8193")
    if _,err:=c1SelectiveLimits();err==nil{t.Fatal("unreviewed capacity accepted")}
}
