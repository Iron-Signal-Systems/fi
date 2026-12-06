// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package spool

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenPrefixCheckpointDoesNotCloseBatch(t *testing.T){
	dir:=filepath.Join(t.TempDir(),"spool")
	w,err:=NewWriter(dir,250000,CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
	if err!=nil{t.Fatal(err)}
	if _,ok,err:=w.SyncOpenPrefix();err!=nil||ok{t.Fatalf("empty writer: %v %v",ok,err)}
	for i:=0;i<1024;i++{if err:=w.Append("Fixture","scope",map[string]int{"i":i});err!=nil{t.Fatal(err)}}
	first,ok,err:=w.SyncOpenPrefix()
	if err!=nil||!ok||first.Records!=1024{t.Fatalf("first prefix: %+v %v",first,err)}
	if len(w.FinalizedBatches())!=0||w.file==nil{t.Fatal("checkpoint closed batch")}
	for i:=1024;i<2048;i++{if err:=w.Append("Fixture","scope",map[string]int{"i":i});err!=nil{t.Fatal(err)}}
	second,ok,err:=w.SyncOpenPrefix()
	if err!=nil||!ok||second.BatchID!=first.BatchID||second.Records!=2048{t.Fatalf("second prefix: %+v %v",second,err)}
	if len(w.FinalizedBatches())!=0{t.Fatal("second checkpoint closed batch")}
	work,path:=w.workDir,w.openPath
	if err:=w.Abandon();err!=nil{t.Fatal(err)}
	if n,err:=VerifyOpenPrefix(work,first);err!=nil||n!=second.Bytes-first.Bytes{t.Fatalf("suffix: %d %v",n,err)}
	if n,err:=VerifyOpenPrefix(work,second);err!=nil||n!=0{t.Fatalf("whole prefix: %d %v",n,err)}
	bad:=second;bad.Records--
	if _,err:=VerifyOpenPrefix(work,bad);!errors.Is(err,ErrBatchCountMismatch){t.Fatalf("count mismatch accepted: %v",err)}
	raw,err:=os.ReadFile(path);if err!=nil{t.Fatal(err)}
	raw[0]^=1
	if err:=os.WriteFile(path,raw,0600);err!=nil{t.Fatal(err)}
	if _,err:=VerifyOpenPrefix(work,first);!errors.Is(err,ErrBatchHashMismatch){t.Fatalf("altered prefix accepted: %v",err)}
	if err:=os.Truncate(path,first.Bytes-1);err!=nil{t.Fatal(err)}
	if _,err:=VerifyOpenPrefix(work,first);!errors.Is(err,ErrBatchSizeMismatch){t.Fatalf("short prefix accepted: %v",err)}
}

func TestOpenPrefixAndFinalizationConserveBytes(t *testing.T){
	w,err:=NewWriter(filepath.Join(t.TempDir(),"spool"),250000,CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
	if err!=nil{t.Fatal(err)}
	if err:=w.Append("Fixture","scope",map[string]int{"i":1});err!=nil{t.Fatal(err)}
	p,ok,err:=w.SyncOpenPrefix();if err!=nil||!ok{t.Fatal(err)}
	if err:=w.Close();err!=nil{t.Fatal(err)}
	b:=w.FinalizedBatches()
	if len(b)!=1||b[0].Manifest.BatchID!=p.BatchID||b[0].Manifest.DataSHA256!=p.SHA256||
		b[0].Manifest.DataBytes!=p.Bytes||b[0].Manifest.RecordCount!=p.Records{t.Fatalf("prefix/finalized differ: %+v",b)}
}
