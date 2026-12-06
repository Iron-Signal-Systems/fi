//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "testing"
)

func TestC1LiveNTFSProfileSurvivesP6Projection(t *testing.T){
    live:=withC1LiveFileBulkLimits(context.Background())
    ctx,err:=privateP6NTFSBulkContext(live)
    if err!=nil{t.Fatal(err)}
    if ctx!=live{t.Fatal("P6 replaced canonical live profile")}
    l:=fileBulkLimitsFromContext(ctx)
    if l.Name!=c1LiveFileBulkProfile||l.ObserveMaxRecords!=8192||
        l.ObserveMaxBytes!=32<<20||l.ChildMaxRows!=8192{
        t.Fatalf("live NTFS bounds changed: %+v",l)
    }
    rows,bytes:=aceCopyLimits(ctx)
    if rows!=8192||bytes!=8<<20{
        t.Fatalf("live ACE bounds changed: %d %d",rows,bytes)
    }
    // The earlier isolated benchmark is a separate reference path.
    historical,err:=privateP6NTFSBulkContext(context.Background())
    if err!=nil{t.Fatal(err)}
    l=fileBulkLimitsFromContext(historical)
    if l.Name!="F3"||l.ChildMaxRows!=4096{
        t.Fatalf("historical profile changed: %+v",l)
    }
    rows,bytes=aceCopyLimits(historical)
    if rows!=4096||bytes!=8<<20{
        t.Fatal("historical ACE profile changed")
    }
    if _,err:=privateP6NTFSBulkContext(nil);err==nil{
        t.Fatal("nil context admitted")
    }
}
