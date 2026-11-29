//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import "testing"

// P5/P6 are deliberately compiled only for dev C1 runs. Keep the raw source
// identity tests in the ordinary test build and the ordered C1 routing checks
// in this tagged file so default CI can compile and exercise the contracts.
func TestC1FullVolumeUSNAndServerBaselineP5P6KindParity(t *testing.T){
 for _,kind:=range []string{"USNVolumeHeader","USNVolumeChange",
  "ServerBaselineObservation","ServerBaselineCollectionError"}{
  t.Run(kind,func(t *testing.T){
   if _,ok:=supportedRecordKinds[kind];!ok{t.Fatal("unreviewed source kind accepted by no router")}
   if !backlogTypedKindAllowed(kind){t.Fatal("new source evidence absent from typed C1 gate")}
   family,err:=privateFamilyForRecordKind(kind)
   if err!=nil{t.Fatal(err)}
   p6,err:=privateP6KindFamily(kind)
   if err!=nil{t.Fatal(err)}
   if kind=="USNVolumeHeader"||kind=="USNVolumeChange"{
    if family!=privateFamilyUSN||p6!=privateP6USN{
     t.Fatalf("original USN event bypassed ordered dependency family: %d %d",family,p6)
    }
   }else if family!=privateFamilyOrderedOther||p6!=privateP6Other{
    t.Fatalf("server baseline was conflated with governed or USN records: %d %d",family,p6)
   }
  })
 }
}
