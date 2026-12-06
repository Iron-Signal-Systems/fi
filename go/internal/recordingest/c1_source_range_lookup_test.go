// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "reflect"
    "testing"
)

func TestBulkSourceContiguousRanges(t *testing.T){
    for _,tc:=range []struct{
        name string
        batches,ordinals []int64
        want []bulkSourceRange
    }{
        {"two runs",[]int64{11,11,12,12},[]int64{5,6,1,2},
            []bulkSourceRange{{11,5,6},{12,1,2}}},
        {"reverse batches",[]int64{12,12,11,11},[]int64{1,2,5,6},
            []bulkSourceRange{{12,1,2},{11,5,6}}},
        {"sparse",[]int64{11,11,12,12},[]int64{1,3,1,2},nil},
        {"reversed ordinal",[]int64{11,11,12,12},[]int64{2,1,1,2},nil},
        {"duplicate ordinal",[]int64{11,11,12,12},[]int64{1,1,1,2},nil},
        {"single",[]int64{11,11},[]int64{1,2},nil},
        {"no compression",[]int64{11,12,13},[]int64{1,1,1},nil},
        {"mismatch",[]int64{11,12},[]int64{1},nil},
    }{
        t.Run(tc.name,func(t *testing.T){
            got:=bulkSourceContiguousRanges(tc.batches,tc.ordinals)
            if !reflect.DeepEqual(got,tc.want){t.Fatalf("ranges=%+v want %+v",got,tc.want)}
        })
    }
    batches,ordinals:=make([]int64,8192),make([]int64,8192)
    for i:=range batches{batches[i]=int64(i/4096+1);ordinals[i]=int64(i%4096+1)}
    got:=bulkSourceContiguousRanges(batches,ordinals)
    if !reflect.DeepEqual(got,[]bulkSourceRange{{1,1,4096},{2,1,4096}}){
        t.Fatalf("8192 exact keys not represented by two ranges: %+v",got)
    }
}
