// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package config

import "testing"

func TestStorageSizeHumanUnits(t *testing.T){
 for input,want:=range map[string]uint64{"0":0,"512M":512<<20,"1T":1<<40,"1.5G":3<<29,"500m":500<<20,"128K":128<<10,"18446744073709551615":^uint64(0),"0.5K":512}{
  got,err:=ParseStorageSize(input)
  if err!=nil||got!=want{t.Fatalf("%q got %d %v want %d",input,got,err,want)}
 }
 for _,input:=range []string{"","-1G","+1G","1e3","1.1K","1.5","1.G",".5G","1 M","1MB","18446744073709551616","16777216T","0.00000000000000000001G"}{
  if _,err:=ParseStorageSize(input);err==nil{t.Fatalf("invalid size accepted: %q",input)}
 }
 got,err:=WorkingStorageLimit(500<<20,3)
 if err!=nil||got!=1500<<20{t.Fatalf("working allowance: %d %v",got,err)}
 if _,err:=WorkingStorageLimit(^uint64(0),3);err==nil{t.Fatal("working allowance overflow")}
 if _,err:=WorkingStorageLimit(0,3);err==nil{t.Fatal("zero working allowance")}
}

func TestFormatStorageSizeExactRoundTrip(t *testing.T){
 for n,want:=range map[uint64]string{
  0:"0",1:"1",1024:"1k",512<<20:"512m",1366<<20:"1366m",
  5<<30:"5g",5<<40:"5t",3<<29:"1536m",1025:"1025",^uint64(0):"18446744073709551615",
 }{
  got:=FormatStorageSize(n)
  if got!=want{t.Fatalf("format %d: got %q want %q",n,got,want)}
  back,err:=ParseStorageSize(got)
  if err!=nil||back!=n{t.Fatalf("round trip %q: %d %v",got,back,err)}
 }
}
