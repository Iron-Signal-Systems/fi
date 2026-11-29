// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package volumeinventory

import (
 "context"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/volumecoverage"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
)

// Native host inventory and opened NTFS file handles MUST identify the same
// physical volume. Otherwise initial USN source bootstrap would fail on 22B,
// or worse bind an original journal to the wrong source. This reads only NTFS
// metadata; it never starts FICollector, writes USN state, or creates a journal.
func TestNativeVolumeInventoryAgreesWithOpenedNTFSRootIdentity(t *testing.T){
 ctx:=context.Background()
 inventory,err:=Discover(ctx)
 if err!=nil{t.Fatalf("native volume inventory: %v",err)}
 plan,err:=volumecoverage.Build(inventory)
 if err!=nil{t.Fatalf("native physical-volume source plan: %v",err)}
 if len(plan.Sources)==0{t.Fatal("no proven local NTFS source to verify")}
 verified:=0
 for _,candidate:=range plan.Sources {
  observed,err:=ntfs.CollectPathStructural(ctx,candidate.CaptureScopeID,
    candidate.RepresentativeRoot,candidate.RepresentativeRoot)
  if err!=nil{
    t.Fatalf("native root %q cannot be re-opened by FI structural NTFS collector: %v",
      candidate.RepresentativeRoot,err)
  }
  actual:=observed.GovernedRoot.VolumeIdentity
  expected:=candidate.VolumeIdentity
  if !strings.EqualFold(actual.VolumeGUID,expected.VolumeGUID)||
    actual.VolumeSerial!=expected.VolumeSerial||
    actual.MethodVersion!=expected.MethodVersion{
    t.Fatalf("source owner for %q conflicts with FI NTFS handle evidence: native=%+v observed=%+v",
      candidate.RepresentativeRoot,expected,actual)
  }
  verified++
 }
 if verified!=len(plan.Sources){t.Fatalf("verified %d/%d native NTFS volume identities",verified,len(plan.Sources))}
}
