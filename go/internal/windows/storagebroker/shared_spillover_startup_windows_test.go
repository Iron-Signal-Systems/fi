// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

func TestSharedSpilloverStartupUsesOneMeasuredInventory(t *testing.T){
 c,roots,principals,pool,_:=spilloverGrantFixture(t)
 c.SharedSpillover=true
 inv:=append([]ficustody.AccountedRoot(nil),pool...)
 inv=append(inv,ficustody.AccountedRoot{ID:strings.ToLower(roots[0].Identity.FinalPath),VolumeID:strings.ToLower(roots[0].VolumeGUID)})
 if _,err:=sharedSpilloverStartupGrants(c,roots,principals,inv);err!=nil{t.Fatal(err)}
 for _,bad:=range []ficustody.AccountedRoot{
  pool[0],
  {ID:pool[0].ID+"\\unclassified"},
  {ID:"other",SharedPoolID:"foreign"},
 }{
  if _,err:=sharedSpilloverStartupGrants(c,roots,principals,append(inv,bad));err==nil{t.Fatalf("admitted unexpected ledger entry %+v",bad)}
 }
 if _,err:=sharedSpilloverStartupGrants(c,roots,principals,inv[1:]);err==nil{t.Fatal("missing sender delivery ledger admitted")}
 c.SharedSpillover=false
 if _,err:=sharedSpilloverStartupGrants(c,roots,principals,inv);err==nil{t.Fatal("implicit shared mode")}
}
