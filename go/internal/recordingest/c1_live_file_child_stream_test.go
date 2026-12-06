// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "fmt"
    "reflect"
    "testing"

    "github.com/jackc/pgx/v5"
)

type c1LiveChildCaptureTx struct{
    pgx.Tx
    tables []string
    rows map[string][][]any
    fail string
    maxRows int
}
func(t *c1LiveChildCaptureTx)CopyFrom(_ context.Context,table pgx.Identifier,cols []string,src pgx.CopyFromSource)(int64,error){
    name:=table[1]
    t.tables=append(t.tables,name)
    if name==t.fail{return 0,fmt.Errorf("injected child failure")}
    var n int
    for src.Next(){
        row,err:=src.Values()
        if err!=nil{return 0,err}
        if len(row)!=len(cols){return 0,fmt.Errorf("child column mismatch")}
        t.rows[name]=append(t.rows[name],append([]any(nil),row...))
        n++
    }
    if n>t.maxRows{t.maxRows=n}
    return int64(n),src.Err()
}
func TestC1LiveFileChildTablesExactReferenceRows(t *testing.T){
    pending:=make([]fileObservationBulkPrepared,8193)
    reference:=newFileChildBulkTables()
    for i:=range pending{
        p,err:=backlogFileObservation(i+1,"2026-12-06T00:00:00Z")
        if err!=nil{t.Fatal(err)}
        if i%2==0{p.NTFS.ContentPrefix=nil}
        r:=fileObservationBulkRecord{sourceRecordID:int64(i+1),ordinal:int64(i+1),value:p.NTFS}
        pending[i].record=r
        if err:=appendFileChildBulkRows(&reference,r);err!=nil{t.Fatal(err)}
    }
    tx:=&c1LiveChildCaptureTx{rows:make(map[string][][]any)}
    ctx:=withC1LiveFileBulkLimits(context.Background())
    if err:=copyC1LiveFileChildTables(ctx,tx,pending,nil);err!=nil{t.Fatal(err)}
    var expectedOrder []string
    for _,table:=range reference.ordered(){
        if len(table.rows)==0{continue}
        expectedOrder=append(expectedOrder,table.name)
        if !reflect.DeepEqual(tx.rows[table.name],table.rows){t.Fatalf("%s evidence changed",table.name)}
    }
    var gotOrder []string
    for _,name:=range tx.tables{
        if len(gotOrder)==0||gotOrder[len(gotOrder)-1]!=name{gotOrder=append(gotOrder,name)}
    }
    if !reflect.DeepEqual(gotOrder,expectedOrder)||tx.maxRows>8192{t.Fatalf("COPY order or bound: %v, %d",gotOrder,tx.maxRows)}
    failed:=&c1LiveChildCaptureTx{rows:make(map[string][][]any),fail:"stream_inventory"}
    if err:=copyC1LiveFileChildTables(ctx,failed,pending[:2],nil);err==nil{t.Fatal("failed parent COPY ignored")}
    if len(failed.rows["stream_observation"])!=0{t.Fatal("stream written after inventory failure")}
}
