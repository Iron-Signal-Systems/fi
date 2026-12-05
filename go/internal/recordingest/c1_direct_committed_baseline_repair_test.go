//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
    "bufio"
    "errors"
    "io"
    "strings"
    "testing"
)

func TestC1BaselineRecoveryOnlyAdmitsTwoTypedRootKinds(t *testing.T){
    allowed:=[]string{"ServerBaselineObservation","ServerBaselineCollectionError"}
    for _,kind:=range allowed{
        if !c1RepairableBaselineKind(kind){t.Fatalf("missing approved baseline kind %q",kind)}
    }
    forbidden:=[]string{
        "FileObservation","WindowsSecurityEvent","WindowsSecurityCoverage",
        "USNVolumeChange","ServerBaselineReceipt","CollectorIdentity",
        "","ServerBaselineCollectionGap",
    }
    for _,kind:=range forbidden{
        if c1RepairableBaselineKind(kind){t.Fatalf("unreviewed SQL kind %q admitted to typed repair",kind)}
    }
}
func TestC1BaselineRecoverySignedLineFraming(t *testing.T){
    reader:=bufio.NewReaderSize(strings.NewReader("one\ntwo\n"),16)
    first,err:=c1ReadBoundedSignedRecord(reader)
    if err!=nil||string(first)!="one\n"{t.Fatalf("first exact LF-terminated record: %q %v",first,err)}
    second,err:=c1ReadBoundedSignedRecord(reader)
    if err!=nil||string(second)!="two\n"{t.Fatalf("second exact LF-terminated record: %q %v",second,err)}
    _,err=c1ReadBoundedSignedRecord(reader)
    if !errors.Is(err,io.EOF){t.Fatalf("expected exact EOF after complete record: %v",err)}
    for _,bad:=range []string{"unterminated","first\nlast_without_lf"}{
        reader=bufio.NewReaderSize(strings.NewReader(bad),16)
        if strings.Contains(bad,"first\n"){
            if _,err=c1ReadBoundedSignedRecord(reader);err!=nil{t.Fatal(err)}
        }
        if _,err=c1ReadBoundedSignedRecord(reader);err==nil||errors.Is(err,io.EOF){
            t.Fatalf("missing trailing LF accepted for %q: %v",bad,err)
        }
    }
    if _,err=c1ReadBoundedSignedRecord(nil);err==nil{t.Fatal("nil signed source reader accepted")}
}

func TestC1V1USNRepairOnlyAdmitsVolumeSourceKinds(t *testing.T){
    for i,kind:=range []string{"USNVolumeHeader","USNVolumeChange","USNCustodyExclusion","USNSelectiveObservation"}{
        if c1USNRepairRank(kind)!=i+1||c1RepairableBaselineKind(kind){t.Fatalf("incorrect separate v1 USN repair rank: %s",kind)}
    }
    for _,kind:=range []string{"USNScopedCapture","USNReadBoundary","USNObjectObservation","FileObservation","ServerBaselineObservation","WindowsSecurityCoverage",""}{
        if c1USNRepairRank(kind)!=0{t.Fatalf("unapproved USN recovery kind: %s",kind)}
    }
}
