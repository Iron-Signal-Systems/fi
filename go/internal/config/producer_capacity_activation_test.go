// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package config

import (
 "testing"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

func TestIndependentCapacityActivationPreflight(t *testing.T){
 v:=ficustody.ProducerCapacityPolicy{RolloverBytes:500<<20,WorkingMultiplier:3,TransactionHeadroomBytes:500<<20}
 c:=Config{
  Spool:SpoolSettings{TargetBatchBytes:128<<20,MaxRecordBytes:64<<20,MaxBatchRecords:250000},
  Sender:SenderSettings{GenerationMaxEncodedBytes:1<<30},
  BoundedStorage:BoundedStorageSettings{WorkingMultiplier:3,ProducerCapacity:ficustody.ProducerCapacityPolicies{Collector:v,Governed:v,USN:v,Security:v}},
 }
 c.BoundedStorage.ProducerCapacity.Security.ProcessingHeadroomBytes=128<<20
 p,err:=ficustody.PlanBoundedPlacement(`C:\FI-Work`,[]ficustody.BoundedRootSpec{
  {Role:ficustody.BoundedWorkingRoot,Drive:"C",Path:`C:\FI-Work`,MaxBytes:1500<<20,MinFreeBytes:8<<30},
  {Role:ficustody.BoundedWorkingRoot,Drive:"G",Path:`G:\FI-Work`,MaxBytes:1500<<20,MinFreeBytes:8<<30},
 },ficustody.BoundedRootSpec{Role:ficustody.BoundedSenderPool,Drive:"G",Path:`G:\FI-Pool`,MaxBytes:50<<30,MinFreeBytes:8<<30},[]string{"C","G"},[]string{"G"})
 if err!=nil{t.Fatal(err)}
 c.ProducerResources.Publication.StreamingTargetBatchBytes=32<<20
 if err:=ValidateIndependentCapacityForPlacement(c,p);err!=nil{t.Fatal(err)}
 for _,mutate:=range []func(*Config){
  func(x *Config){x.BoundedStorage.ProducerCapacity.Security.ProcessingHeadroomBytes=0},
  func(x *Config){x.BoundedStorage.ProducerCapacity.Collector.TransactionHeadroomBytes=8<<20},
  func(x *Config){x.Sender.GenerationMaxEncodedBytes=64<<20},
  func(x *Config){x.BoundedStorage.ProducerCapacity.USN.RolloverBytes=64<<20;x.BoundedStorage.ProducerCapacity.USN.TransactionHeadroomBytes=64<<20},
 }{
  bad:=c;mutate(&bad)
  if err:=ValidateIndependentCapacityForPlacement(bad,p);err==nil{t.Fatal("unusable native producer capacity admitted")}
 }
}
