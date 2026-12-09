// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package transportsender

import (
 "context"
 "io"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

func TestRollingOriginalBatchOpener(t *testing.T){
 root:=t.TempDir()
 ctx,cancel:=context.WithCancel(context.Background())
 defer cancel()
 b:=transportgeneration.BatchInventoryEntry{BatchID:"one",DataBytes:4,ManifestBytes:3,DataSHA256:strings.Repeat("a",64),ManifestSHA256:strings.Repeat("b",64)}
 v:=transportgeneration.BatchInventory{Version:transportgeneration.BatchInventoryVersion,SourceID:"source",EnvelopeID:"envelope",Batches:[]transportgeneration.BatchInventoryEntry{b}}
 for name,raw:=range map[string]string{"batch-one.jsonl":"data","batch-one.manifest.json":"man"}{
  if err:=os.WriteFile(filepath.Join(root,name),[]byte(raw),0600);err!=nil{t.Fatal(err)}
 }
 open,err:=NewRollingOriginalBatchOpener(ctx,root,v)
 if err!=nil{t.Fatal(err)}
 wrong:=b;wrong.DataBytes++
 if _,_,err:=open(wrong);err==nil{t.Fatal("altered inventory entry admitted")}
 m,d,err:=open(b)
 if err!=nil{t.Fatal(err)}
 raw,err:=io.ReadAll(m)
 if err!=nil||string(raw)!="man"{t.Fatal("manifest",err)}
 raw,err=io.ReadAll(d)
 if err!=nil||string(raw)!="data"{t.Fatal("data",err)}
 m.Close();d.Close()
 if err:=os.WriteFile(filepath.Join(root,"batch-one.jsonl"),[]byte("longer"),0600);err!=nil{t.Fatal(err)}
 if _,_,err:=open(b);err==nil{t.Fatal("wrong size admitted")}
 cancel()
 if _,_,err:=open(b);err==nil{t.Fatal("cancelled opener admitted")}
}
