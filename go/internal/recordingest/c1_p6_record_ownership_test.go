//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "testing"
    "unsafe"
)

func TestC1P6SecurityProofOwnership(t *testing.T){
    // A non-Security row must not allocate an unused Security proof.
    line:=privateParallelLine{ordinal:1}
    if privateP6SecurityProof(&line)!=nil{t.Fatal("unselected proof allocated")}
    if testing.AllocsPerRun(100,func(){if privateP6SecurityProof(&line)!=nil{panic("unexpected proof")}})!=0{
        t.Fatal("unselected proof allocated")
    }
    line.selected=true
    line.security.sourceRecordID=17
    line.security.eventID=4624
    line.security.digest=[]byte{1,2,3}
    proof:=privateP6SecurityProof(&line)
    if proof==nil||proof.sourceRecordID!=17||proof.eventID!=4624{t.Fatal("selected proof changed")}
    // Reusing the wrapper cannot change the independent Security proof.
    line=privateParallelLine{}
    if proof.sourceRecordID!=17||proof.eventID!=4624||len(proof.digest)!=3{t.Fatal("proof lifetime tied to reusable wrapper")}
    // Compare the actual layout against the old embedded payload layout.
    type oldRecord struct{
        signedBatchIndex int
        sourceBatchID,ordinal int64
        prepared SourceRecord
        selectedSinglePass bool
        singlePassSecurity securityBulkRecord
    }
    oldSize,newSize:=unsafe.Sizeof(oldRecord{}),unsafe.Sizeof(privateP6Record{})
    if newSize>=oldSize{t.Fatalf("handoff record did not shrink: old=%d new=%d",oldSize,newSize)}
    t.Logf("P6 record layout bytes old=%d new=%d",oldSize,newSize)
}
