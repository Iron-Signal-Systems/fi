// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package config

import (
 "strings"
 "testing"
)

func TestRetainedInventoryCanonicalAndBounded(t *testing.T){
 a:=RetainedDirectory{Path:`C:\ProgramData\FI-retained-20261205T080000Z-0123456789abcdef01234567`,VolumeSerial:1,FileIndex:1<<48|15}
 b:=RetainedDirectory{Path:`G:\FI-Pool-retained-20261205T080000Z-0123456789abcdef01234567`,VolumeSerial:2,FileIndex:1<<48|16}
 raw,err:=EncodeRetainedInventory([]RetainedDirectory{b,a})
 if err!=nil{t.Fatal(err)}
 got,err:=DecodeRetainedInventory(raw)
 if err!=nil||len(got)!=2||got[0]!=a||got[1]!=b{t.Fatalf("inventory: %+v %v",got,err)}
 for _,bad:=range []string{raw+" ",strings.Replace(raw,"file_index","unknown",1),"[]","null"}{if _,err:=DecodeRetainedInventory(bad);err==nil{t.Fatal("noncanonical inventory accepted")}}
 for _,bad:=range []RetainedDirectory{
  {Path:`C:\Users\Customer-retained-20261205T080000Z-0123456789abcdef01234567`,FileIndex:12},
  {Path:`C:\ProgramData\FI-retained-customer`,FileIndex:12},
  {Path:a.Path,FileIndex:0},
 }{if _,err:=EncodeRetainedInventory([]RetainedDirectory{bad});err==nil{t.Fatal("invalid retained identity accepted")}}
 if _,err:=EncodeRetainedInventory([]RetainedDirectory{a,a});err==nil{t.Fatal("duplicate accepted")}
 if err:=ValidateRetainedInventoryScope(raw,[]string{`G:\FI-Test`});err!=nil{t.Fatal(err)}
 if err:=ValidateRetainedInventoryScope(raw,[]string{a.Path+`\customer`});err==nil{t.Fatal("governed overlap accepted")}
}
