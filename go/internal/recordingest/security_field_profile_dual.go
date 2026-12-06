// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "fmt"
    "strconv"
)

// P3's established field envelope remains unchanged. Only the explicitly
// selected C1 two-group Security experiment doubles it, without changing
// event/source limits of ordinary P1/P3 or any production path.
func securityFieldCopyRowsForContext(ctx context.Context) int {
    if ctx!=nil{if l,ok:=ctx.Value(securityLiveFieldLimitsKey{}).(securityLiveFieldLimits);ok{return l.rows}}
    if securityC1COPYExperimentEnabled(ctx) { return 65536 }
	if securityBulkLimitsFromContext(ctx).Name == "P3" {
		return 32768
	}
	return securityFieldCopyMaxRows
}
func securityFieldCopyBytesForContext(ctx context.Context) int64 {
    if ctx!=nil{if l,ok:=ctx.Value(securityLiveFieldLimitsKey{}).(securityLiveFieldLimits);ok{return l.bytes}}
    if securityC1COPYExperimentEnabled(ctx) { return 16 << 20 }
	if securityBulkLimitsFromContext(ctx).Name == "P3" {
		return 8 << 20
	}
	return securityFieldCopyMaxBytes
}

// Streaming field COPY retains no expanded child matrix. Allow a bounded
// larger call to reduce COPY setup/finish and repeated FK work scheduling.
// Parent event and shared signed-byte limits are unchanged. The historical
// clone experiment and ordinary ingest retain their existing settings.
type securityLiveFieldLimitsKey struct{}
type securityLiveFieldLimits struct{rows int;bytes int64}
func parseSecurityLiveFieldLimits(rawRows,rawMiB string)(securityLiveFieldLimits,error){
    l:=securityLiveFieldLimits{65536,16<<20}
    if rawRows!=""{
        n,err:=strconv.Atoi(rawRows)
        if err!=nil||n<16384||n>262144{return l,fmt.Errorf("FI Security field COPY rows must be 16384..262144, got %q",rawRows)}
        l.rows=n
    }
    if rawMiB!=""{
        n,err:=strconv.Atoi(rawMiB)
        if err!=nil||n<4||n>64{return l,fmt.Errorf("FI Security field COPY MiB must be 4..64, got %q",rawMiB)}
        l.bytes=int64(n)<<20
    }
    return l,nil
}
