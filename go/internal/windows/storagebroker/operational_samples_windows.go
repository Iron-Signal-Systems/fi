// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "context"
 "crypto/rand"
 "encoding/hex"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/telemetrybackend"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/servicediag"
)

const authoritySampleInterval=30*time.Second

// Sample the authority's existing ledger; never walk payload directories.
// Each physical volume is queried once per pass. Root and aggregate pool
// views are explicitly distinct, so a consumer must not sum their limits.
func authorityOperationalEntries(ctx context.Context,a *ficustody.StorageAccounting,inventory []ficustody.AccountedRoot,host,run string,sequence *uint64,at time.Time,free func(string)(uint64,error),emit func(telemetrybackend.Entry)){
 type freeSample struct{bytes uint64;valid bool}
 volumes:=map[string]freeSample{}
 seenPools:=map[string]bool{}
 publish:=func(r ficustody.AccountedRoot,view string,u ficustody.StorageUsage,err error){
  if ctx.Err()!=nil{return}
  *sequence++
  data:=map[string]interface{}{"service":AuthorityServiceName,"revision":"fi-local-storage-health/1","view":view,"root_id":r.ID,"volume_id":r.VolumeID,"shared_pool_id":r.SharedPoolID,"valid":err==nil,"limit_bytes":r.LimitBytes,"min_free_bytes":r.MinFreeBytes}
  if err==nil{data["usage"]=u}else{data["usage_error"]=err.Error()}
  v:=volumes[r.VolumeID]
  data["free_valid"]=v.valid
  if v.valid{data["free_bytes"]=v.bytes}
  emit(telemetrybackend.Entry{Version:1,Host:host,RunID:run,Sequence:*sequence,Stream:"samples",ObservedAt:at.UTC(),Data:data})
 }
 for _,r:=range inventory{
  if ctx.Err()!=nil{return}
  if _,ok:=volumes[r.VolumeID];!ok{
   n,err:=free(r.VolumeID)
   volumes[r.VolumeID]=freeSample{n,err==nil}
  }
  u,err:=a.Usage(r.ID)
  publish(r,"root",u,err)
  if r.SharedPoolID!=""&&r.ID==r.SharedPoolID&&!seenPools[r.SharedPoolID]{
   seenPools[r.SharedPoolID]=true
   u,err=a.SharedPoolUsage(r.ID)
   publish(r,"shared_pool",u,err)
  }
 }
}

func runAuthorityOperationalSamples(ctx context.Context,a *ficustody.StorageAccounting,host string,inventory []ficustody.AccountedRoot){
 var random [16]byte
 if _,err:=rand.Read(random[:]);err!=nil{
  _=servicediag.ReportRuntimeFailure(AuthorityServiceName,"FI storage telemetry run identity unavailable: "+err.Error())
  return
 }
 run:=hex.EncodeToString(random[:])
 var sequence uint64
 sample:=func(){
  authorityOperationalEntries(ctx,a,inventory,host,run,&sequence,time.Now(),ficustody.NativeVolumeFreeBytes,func(e telemetrybackend.Entry){
   // Local diagnostics are advisory. Never stop authority admission
   // or a producer because the OS event channel is unavailable.
   _=servicediag.ReportOperationalSample(AuthorityServiceName,e)
  })
 }
 sample()
 ticker:=time.NewTicker(authoritySampleInterval)
 defer ticker.Stop()
 for{
  select{case <-ctx.Done():return;case <-ticker.C:sample()}
 }
}
