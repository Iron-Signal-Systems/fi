// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)
func TestWorkingFootprintExcludesReceiptsAndRetainsEmptyObjects(t *testing.T){
 w:=ficustody.BoundedWorkingClaimFootprint{
  Receipts:ficustody.ReclamationFootprint{Identity:strings.Repeat("a",64),Bytes:100},
  RetiredSource:ficustody.ReclamationFootprint{Identity:strings.Repeat("b",64),Bytes:20},
  Snapshot:ficustody.ReclamationFootprint{Identity:strings.Repeat("c",64),Bytes:20},
  Sealed:ficustody.ReclamationFootprint{Identity:strings.Repeat("d",64),Bytes:0},
 }
 f,err:=workingCopyFootprint(w)
 if err!=nil||f.Bytes!=40||len(f.Identity)!=64{t.Fatalf("footprint %+v %v",f,err)}
 w.Receipts.Bytes+=1000
 again,err:=workingCopyFootprint(w)
 if err!=nil||again!=f{t.Fatal("receipt affected reclaimed bytes")}
 w.RetiredSource=ficustody.ReclamationFootprint{}
 w.Snapshot=ficustody.ReclamationFootprint{}
 f,err=workingCopyFootprint(w)
 if err!=nil||f.Bytes!=0||f.Identity==""{t.Fatal("empty object treated as absent")}
 w.Sealed=ficustody.ReclamationFootprint{}
 f,err=workingCopyFootprint(w)
 if err!=nil||f!=(ficustody.ReclamationFootprint{}){t.Fatal("absent copies credited")}
 w.Sealed.Bytes=1
 if _,err:=workingCopyFootprint(w);err==nil{t.Fatal("unverified bytes admitted")}
}
