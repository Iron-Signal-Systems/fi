// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "testing"
    "strings"
)

func TestC1LiveFileCopyLimits(t *testing.T){
    ctx:=withC1LiveFileBulkLimits(context.Background())
    limits:=fileBulkLimitsFromContext(ctx)
    if limits.ObserveMaxRecords!=8192||limits.ObserveMaxBytes!=32<<20||
        limits.HashMaxRows!=8192||limits.HashMaxBytes!=8<<20||limits.ChildMaxRows!=8192{
        t.Fatalf("live COPY limits: %+v",limits)
    }
    rows,bytes:=aceCopyLimits(ctx)
    if rows!=8192||bytes!=8<<20{t.Fatalf("ACE limits: %d/%d",rows,bytes)}
    if defaultFileBulkLimits().HashMaxRows!=1024{t.Fatal("standalone reference profile changed")}
    writer:=newContentHashCopyState()
    tx:=&contentHashChunkCaptureTx{}
    for i:=0;i<8193;i++{
        if err:=writer.add(ctx,tx,contentHashChunkTestRow("small"));err!=nil{t.Fatal(err)}
    }
    if err:=writer.flush(ctx,tx);err!=nil{t.Fatal(err)}
    if len(tx.calls)!=2||tx.calls[0]!=8192||tx.calls[1]!=1||writer.copied!=8193{
        t.Fatalf("live hash COPY counts: %v",tx.calls)
    }
    if len(writer.rows)!=0||cap(writer.rows)<8192||writer.rows[:1][0]!=nil{
        t.Fatal("successful COPY did not clear and retain its backing array")
    }
}

func TestC1FileChildCopyByteAndRowBounds(t *testing.T){
    small:=[][]any{{"a"},{"b"},{"c"}}
    if end:=c1FileChildCopyEnd(small,0,2,8<<20);end!=2{t.Fatal("row cap not enforced")}
    large:=strings.Repeat("x",4<<20)
    rows:=[][]any{{large},{large},{"tiny"}}
    if end:=c1FileChildCopyEnd(rows,0,8192,8<<20);end!=1{t.Fatal("byte cap not enforced")}
    if end:=c1FileChildCopyEnd(rows,1,8192,8<<20);end!=3{t.Fatal("later rows not combined")}
    oversized:=[][]any{{strings.Repeat("x",9<<20)},{"next"}}
    if end:=c1FileChildCopyEnd(oversized,0,8192,8<<20);end!=1{t.Fatal("oversized row not isolated")}
}
