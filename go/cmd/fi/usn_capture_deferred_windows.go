// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
 "context"
 "errors"
 "fmt"
 "reflect"
 "strconv"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

// captureUSNDeferredOnceWithReaders is the v2 native source adapter. It reads
// exactly one physical NTFS volume journal interval. FI-only read windows
// advance a VOLATILE cursor without touching FI custody. When ordinary server
// activity appears, the combined original interval and counted FI exclusions
// are durably sealed before the capture cursor advances.
//
// This function is NOT a configuration or service activation gate: only a
// fresh, native-verified v2 source anchor may construct its DeferredCapture.
// No old v1 service is permitted to opt in implicitly.
func captureUSNDeferredOnceWithReaders(
 ctx context.Context,scope,representativeRoot string,
 store *usncapture.Store,source *ficustody.DeferredCapture,
 query captureQuery,read captureRead,
)(bool,error){
 if ctx==nil||scope==""||representativeRoot==""||
    store==nil||source==nil||query==nil||read==nil{
  return false,errors.New("FI v1 deferred raw capture dependencies missing")
 }
 if err:=ctx.Err();err!=nil{return false,err}
 cursor:=store.CaptureCursor()
 if cursor.ScopeID!=scope||cursor.NextUSN!=source.DurableUSN(){
  return false,fmt.Errorf("%w: FI v1 durable source cursor differs from recovered native snapshot",usncapture.ErrConflict)
 }
 journal,err:=query(ctx,scope,representativeRoot)
 if err!=nil{return false,nativeUSNReadError("NTFS source query",err)}
 if err:=records.ValidateUSNJournalState(journal);err!=nil{return false,err}
 if journal.ScopeID!=scope||journal.JournalID!=cursor.JournalID||
    !reflect.DeepEqual(journal.VolumeIdentity,cursor.VolumeIdentity){
  return false,fmt.Errorf("%w: FI v1 NTFS volume or journal changed",usncapture.ErrConflict)
 }
 durable,err:=strconv.ParseUint(cursor.NextUSN,10,64)
 if err!=nil{return false,err}
 volatile,err:=strconv.ParseUint(source.VolatileUSN(),10,64)
 if err!=nil{return false,err}
 first,err:=strconv.ParseUint(journal.FirstUSN,10,64)
 if err!=nil{return false,err}
 low,err:=strconv.ParseUint(journal.LowestValidUSN,10,64)
 if err!=nil{return false,err}
 head,err:=strconv.ParseUint(journal.NextUSN,10,64)
 if err!=nil{return false,err}
 // Crash replay requires the last DURABLE point, not just the in-memory
 // point. If only FI-owned activity aged out, do not invent continuity.
 if durable<first||(low!=0&&durable<low){
  return false,fmt.Errorf("%w: FI source recovery cursor aged out (durable=%d first=%d lowest=%d)",usncapture.ErrGap,durable,first,low)
 }
 if volatile<durable||volatile>head{
  return false,fmt.Errorf("%w: FI v1 volatile source checkpoint outside exact NTFS journal",usncapture.ErrConflict)
 }
 if volatile==head{return false,nil}
 batch,err:=read(ctx,scope,representativeRoot,source.VolatileUSN())
 if err!=nil{return false,nativeUSNReadError("NTFS raw read",err)}
 if batch.NextUSN==source.VolatileUSN(){return false,nil}
 if err:=verifyUSNReadBeyondSampledHead(
  ctx,scope,representativeRoot,cursor.NextUSN,journal,batch,query,
 );err!=nil{return false,err}
 prepared,err:=source.Step(batch)
 if err!=nil{return false,err}
 if prepared==nil{
  // No disk write for an FI-only window, or it would self-trigger forever.
  return true,nil
 }
 // A clean capacity denial occurs before the raw segment/cursor write.
 // Retry the very same in-memory PreparedRead, outside the Store lock;
 // never perform another native read or call Step while it is pending.
 if err:=ficustody.RetryCapacityDenial(ctx,func()error{return source.PersistPrepared(prepared,store)});err!=nil{return false,err}
 return true,nil
}
