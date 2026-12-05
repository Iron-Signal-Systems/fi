// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build linux || freebsd

package generationready

import (
    "strings"
    "testing"
)

func TestAcceptanceExactDurableHandoff(t *testing.T){
    root:=t.TempDir()
    a:=Acceptance{SourceID:"source.example",GenerationID:"generation-1",ReceiptSHA256:strings.Repeat("a",64)}
    name,err:=a.Name();if err!=nil{t.Fatal(err)}
    if _,err=PublishForSource(root,a.SourceID,name);err!=nil{t.Fatal(err)}
    if err=PublishAcceptance(root,a);err!=nil{t.Fatal(err)}
    if err=PublishAcceptance(root,a);err!=nil{t.Fatal(err)}
    conflict:=a;conflict.ReceiptSHA256=strings.Repeat("b",64)
    if err=PublishAcceptance(root,conflict);err==nil{t.Fatal("conflict accepted")}
    pending,err:=ReadAcceptances(root)
    if err!=nil||len(pending)!=1||pending[0]!=a{t.Fatalf("pending=%v err=%v",pending,err)}
    if ok,err:=ReceiptNamePresentForSource(root,a.SourceID,name);err!=nil||!ok{t.Fatalf("READY lost: %v %v",ok,err)}
    if err=RemoveReceiptNamesForSource(root,a.SourceID,[]string{name});err!=nil{t.Fatal(err)}
    if err=RemoveAcceptance(root,a);err!=nil{t.Fatal(err)}
    pending,err=ReadAcceptances(root)
    if err!=nil||len(pending)!=0{t.Fatalf("retirement=%v %v",pending,err)}
}
