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

func TestAccountedWriterReservesBeforeOpeningAndChargesAbandon(t *testing.T){
 w,err:=NewWriter(filepath.Join(t.TempDir(),"spool"),10,CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
 if err!=nil{t.Fatal(err)}
 w.targetBatchBytes=4096
 denial:=errors.New("fixture volume full")
 deny:=true
 reserves,finishes:=0,0
 var actual uint64
 w.capacity=&BatchCapacityAuthority{
  Reserve:func(n uint64)(func(uint64)error,error){
   reserves++
   want,_:=batchPeakBytes(4096)
   if n!=want{t.Fatalf("peak reservation %d != %d",n,want)}
   if deny{return nil,denial}
   return func(n uint64)error{finishes++;actual=n;return nil},nil
  },
  Poison:func()error{t.Fatal("normal capacity denial poisoned authority");return nil},
 }
 if err:=w.Append("fixture","scope",map[string]int{"i":1});!errors.Is(err,denial){t.Fatalf("capacity denial: %v",err)}
 if w.file!=nil||w.allocation!=nil{t.Fatal("denied write opened work")}
 deny=false
 for i:=0;i<3;i++{if err:=w.Append("fixture","scope",map[string]int{"i":i});err!=nil{t.Fatal(err)}}
 if reserves!=2||finishes!=0{t.Fatal("reserved per record or settled early")}
 expected:=w.dataBytes
 path:=w.openPath
 if err:=w.Abandon();err!=nil{t.Fatal(err)}
 if finishes!=1||actual!=uint64(expected){t.Fatalf("abandon charged %d, expected %d",actual,expected)}
 if info,err:=os.Stat(path);err!=nil||info.Size()!=expected{t.Fatal("abandon lost source work")}
 if err:=w.Abandon();err!=nil||finishes!=1{t.Fatal("double settlement")}
}

func TestAccountedWriterChargesFinalPair(t *testing.T){
 w,err:=NewWriter(filepath.Join(t.TempDir(),"spool"),10,CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
 if err!=nil{t.Fatal(err)}
 var charged uint64
 calls:=0
 w.capacity=&BatchCapacityAuthority{
  Reserve:func(uint64)(func(uint64)error,error){return func(n uint64)error{calls++;charged=n;return nil},nil},
  Poison:func()error{t.Fatal("normal publication poisoned authority");return nil},
 }
 if err:=w.Append("fixture","scope",map[string]int{"i":1});err!=nil{t.Fatal(err)}
 if err:=w.Close();err!=nil{t.Fatal(err)}
 batches:=w.FinalizedBatches()
 if len(batches)!=1||calls!=1{t.Fatalf("finalized %d, settlements %d",len(batches),calls)}
 var size uint64
 for _,p:=range []string{batches[0].DataPath,batches[0].ManifestPath}{info,err:=os.Stat(p);if err!=nil{t.Fatal(err)};size+=uint64(info.Size())}
 if charged!=size{t.Fatalf("charged %d, physical length %d",charged,size)}
 if err:=w.Close();err!=nil||calls!=1{t.Fatal("double close settlement")}
}
