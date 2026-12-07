// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import "testing"

func TestIndependentActivationInventory(t *testing.T){
 for _,tc:=range []struct{four,five,bounded bool;identities,services int}{
  {false,false,false,7,8},{true,false,false,8,9},{true,false,true,8,10},{true,true,true,9,11},
 }{
  i,s,err:=independentActivationInventory(tc.four,tc.five,tc.bounded)
  if err!=nil||i!=tc.identities||s!=tc.services{t.Fatalf("inventory %+v: %d %d %v",tc,i,s,err)}
 }
 for _,tc:=range [][3]bool{{true,true,false},{false,true,true},{false,false,true}}{
  if _,_,err:=independentActivationInventory(tc[0],tc[1],tc[2]);err==nil{t.Fatal("incomplete activation inventory admitted",tc)}
 }
}
