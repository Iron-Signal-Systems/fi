// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "context"
 "errors"
 "testing"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/telemetrybackend"
)

func TestAuthorityOperationalSamplesSeparatePoolAndMissingFree(t *testing.T){
 inv:=[]ficustody.AccountedRoot{
  {ID:"pool",VolumeID:"G",SharedPoolID:"pool",LimitBytes:1000,MinFreeBytes:10,UsedBytes:100},
  {ID:"spill",VolumeID:"G",SharedPoolID:"pool",LimitBytes:1000,MinFreeBytes:10,UsedBytes:200},
  {ID:"working",VolumeID:"C",LimitBytes:500,MinFreeBytes:10,UsedBytes:50},
 }
 a,err:=ficustody.NewStorageAccounting(inv,func(string)(uint64,error){return 10000,nil})
 if err!=nil{t.Fatal(err)}
 var seq uint64
 probes:=map[string]int{}
 var got []telemetrybackend.Entry
 at:=time.Now().UTC()
 authorityOperationalEntries(context.Background(),a,inv,"source","run",&seq,at,func(v string)(uint64,error){
  probes[v]++
  if v=="C"{return 0,errors.New("unavailable")}
  return 900,nil
 },func(e telemetrybackend.Entry){got=append(got,e)})
 if len(got)!=4||seq!=4||probes["G"]!=1||probes["C"]!=1{t.Fatal("incorrect sample cardinality",got,probes)}
 for i,e:=range got{
  if err:=telemetrybackend.ValidateEntry(e);err!=nil||e.Sequence!=uint64(i+1)||!e.ObservedAt.Equal(at){t.Fatal("invalid sample",e,err)}
 }
 if got[1].Data["view"]!="shared_pool"||got[1].Data["usage"].(ficustody.StorageUsage).UsedBytes!=300{t.Fatal("missing aggregate")}
 if got[3].Data["free_valid"]!=false{t.Fatal("unavailable read marked valid")}
 if _,ok:=got[3].Data["free_bytes"];ok{t.Fatal("missing free space presented as zero")}
}
