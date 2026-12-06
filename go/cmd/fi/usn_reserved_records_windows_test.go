// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//go:build windows

package main

import(
 "testing"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func TestUSNPreparedGroupClosesAtCompleteSourceInterval(t *testing.T){
 g:=usnPreparedGroup{limits:spool.ReplayLimits{MaxBatchRecords:3,MaxRecordBytes:4096,TargetBatchBytes:1<<20},
  payload:usnReservedRecords{maxBytes:1<<20,maxRecordBytes:4096}}
 add:=func(n int)func(*usnReservedRecords)error{
  return func(r *usnReservedRecords)error{
   for i:=0;i<n;i++{if err:=r.Append("USNVolumeChange","scope",map[string]int{"ordinal":i});err!=nil{return err}}
   return nil
  }
 }
 ok,full,err:=g.admit(add(2))
 if err!=nil||!ok||full{t.Fatal("first interval",ok,full,err)}
 size:=g.payload.bytes
 ok,full,err=g.admit(add(2))
 if err!=nil||ok||!full||g.payload.bytes!=size||len(g.prefix(1))!=2||len(g.payload.records)!=2{t.Fatal("crossing interval not rolled back",ok,full,err)}
 ok,full,err=g.admit(add(1))
 if err!=nil||!ok||!full||len(g.prefix(2))!=3||len(g.prefix(1))!=2{t.Fatal("exact count closure",ok,full,err)}
}
func TestUSNPreparedGroupUsesWireBytesNotPayloadBytes(t *testing.T){
 g:=usnPreparedGroup{limits:spool.ReplayLimits{MaxBatchRecords:100,MaxRecordBytes:4096,TargetBatchBytes:1<<20},
  payload:usnReservedRecords{maxBytes:1<<20,maxRecordBytes:4096}}
 add:=func(r *usnReservedRecords)error{return r.Append("USNVolumeHeader","scope",map[string]string{"value":"<&>"})}
 ok,_,err:=g.admit(add)
 if err!=nil||!ok{t.Fatal(err)}
 n,err:=spool.ReservedRecordEncodedBytes(g.prefix(1)[0],4096)
 if err!=nil||n!=g.payload.bytes||n<=int64(len(g.prefix(1)[0].Payload)){t.Fatal("wrong encoded size",n,err)}
 g.limits.TargetBatchBytes=2*n-1
 ok,full,err:=g.admit(add)
 if err!=nil||ok||!full||g.payload.bytes!=n{t.Fatal("byte boundary not honored",ok,full,err)}
}
