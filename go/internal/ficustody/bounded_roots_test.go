// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import (
 "errors"
 "testing"
)

func TestBoundedRootInventory(t *testing.T){
 working:=[]BoundedRootSpec{
  {Role:BoundedWorkingRoot,Drive:"G",Path:`G:\FI-Custody`,MaxBytes:1500<<20,MinFreeBytes:8<<30},
  {Role:BoundedWorkingRoot,Drive:"C",Path:`C:\ProgramData\FI\custody`,MaxBytes:1500<<20,MinFreeBytes:8<<30},
 }
 pool:=BoundedRootSpec{Role:BoundedSenderPool,Drive:"G",Path:`G:\FI-Sender`,MaxBytes:50<<30,MinFreeBytes:8<<30}
 got,err:=BoundedRootInventory(working,pool)
 if err!=nil||len(got)!=3||got[0].Drive!="C"||got[2]!=pool{t.Fatalf("inventory: %+v %v",got,err)}
 for _,bad:=range []BoundedRootSpec{
  {Role:BoundedSenderPool,Drive:"G",Path:`G:\FI-Custody\sender`,MaxBytes:50<<30,MinFreeBytes:8<<30},
  {Role:BoundedSenderPool,Drive:"C",Path:`G:\FI-Sender`,MaxBytes:50<<30,MinFreeBytes:8<<30},
  {Role:BoundedSenderPool,Drive:"G",Path:`G:\FI-Sender`,MaxBytes:50<<30,MinFreeBytes:1<<30},
 }{
  if _,err:=BoundedRootInventory(working,bad);err==nil{t.Fatalf("accepted bad pool %+v",bad)}
 }
 if _,err:=BoundedRootInventory(append(working,working[0]),pool);err==nil{t.Fatal("duplicate working volume admitted")}
}
func TestWorkingAdmissionSeparatesWorkingLimitAndVolumeReserve(t *testing.T){
 a:=WorkingAdmission{UsedBytes:800,ReservedBytes:200,NextBytes:500,LimitBytes:1500,VolumeFreeBytes:10000,VolumeReservedBytes:1000,MinFreeBytes:8000}
 if err:=a.Check();err!=nil{t.Fatal(err)}
 b:=a;b.NextBytes++
 if err:=b.Check();!errors.Is(err,ErrWorkingCapacity){t.Fatalf("working limit: %v",err)}
 b=a;b.VolumeFreeBytes=9499
 if err:=b.Check();!errors.Is(err,ErrVolumeReserve){t.Fatalf("physical reserve: %v",err)}
 b=a;b.ReservedBytes=^uint64(0)
 if err:=b.Check();!errors.Is(err,ErrWorkingCapacity){t.Fatal("overflowing working reservation admitted")}
 b=a;b.VolumeReservedBytes=^uint64(0)
 if err:=b.Check();!errors.Is(err,ErrVolumeReserve){t.Fatal("overflowing volume reservation admitted")}
}
