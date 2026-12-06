// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "errors"
    "fmt"
    "os"
    "strconv"
    "strings"
    "sync"
    "sync/atomic"
)

// Process-owned accelerator for immutable canonical identity rows only.
// No file metadata, observation, coverage, or acceptance state is shared.
// The live singleton owns the database lifetime; reset/restore/identity
// mutation requires stopping C1 before changing canonical tables.
type ntfsCommittedIdentityCache struct{
    mu sync.RWMutex
    objects *ntfsObjectCache
    scopes *ntfsScopeIdentityCache
    hits atomic.Int64
    objectHits,objectMisses atomic.Int64
    volumeHits,volumeMisses atomic.Int64
    rootHits,rootMisses atomic.Int64
    failed bool
}
// A single process-wide budget, never multiplied by the SQL worker count.
// 256 bytes is a conservative planning allowance per ordinary NTFS entry,
// not a promise of exact Go RSS. Transaction-local caches retain their
// existing independent bounds. No preallocation of the full budget.
const ntfsCommittedEntryBudgetBytes=256
const ntfsCommittedDefaultBudgetMiB=256
const ntfsCommittedMaxBudgetMiB=4096

func ntfsCommittedCacheLimit(raw string)(int,error){
    if raw==""{return ntfsCommittedDefaultBudgetMiB*1024*1024/ntfsCommittedEntryBudgetBytes,nil}
    // Support human-readable binary MiB/GiB with the existing FI size style.
    v:=strings.ToLower(strings.TrimSpace(raw))
    unit:=int64(1)
    if strings.HasSuffix(v,"g"){unit=1024;v=strings.TrimSuffix(v,"g")
    }else if strings.HasSuffix(v,"m"){v=strings.TrimSuffix(v,"m")
    }else{return 0,errors.New("FI C1 identity cache budget requires m or g suffix")}
    n,err:=strconv.ParseInt(v,10,64)
    if err!=nil||n<1||n>ntfsCommittedMaxBudgetMiB/unit||n*unit<1{
        return 0,fmt.Errorf("FI C1 identity cache budget %q outside 1m..4g",raw)
    }
    return int(n*unit*1024*1024/ntfsCommittedEntryBudgetBytes),nil
}

func newNTFSCommittedIdentityCache()*ntfsCommittedIdentityCache{
    limit,err:=ntfsCommittedCacheLimit(os.Getenv("FI_C1_NTFS_COMMITTED_CACHE_BUDGET"))
    // Live startup validates this same setting before any SQL activity.
    // Non-live callers keep the safe default if an invalid environment
    // setting is present.
    if err!=nil{limit=ntfsObjectCacheMaxEntries}
    return newNTFSCommittedIdentityCacheWithLimit(limit)
}
func newNTFSCommittedIdentityCacheWithLimit(limit int)*ntfsCommittedIdentityCache{
    return &ntfsCommittedIdentityCache{objects:newNTFSObjectCacheWithLimit(limit),scopes:newNTFSScopeIdentityCache()}
}
func(c *ntfsCommittedIdentityCache)attach(ctx context.Context){
    if local,_:=ctx.Value(ntfsObjectCacheContextKey{}).(*ntfsObjectCache);local!=nil{local.committed=c}
    if local,_:=ctx.Value(ntfsScopeIdentityCacheContextKey{}).(*ntfsScopeIdentityCache);local!=nil{local.committed=c}
}
func(c *ntfsCommittedIdentityCache)lookupObject(k ntfsObjectCacheKey)(ntfsObjectCacheEntry,bool){
    c.mu.RLock()
    defer c.mu.RUnlock()
    if c.failed{return ntfsObjectCacheEntry{},false}
    v,ok:=c.objects.objects[k]
    if ok{c.hits.Add(1);c.objectHits.Add(1)}else{c.objectMisses.Add(1)}
    return v,ok
}
func(c *ntfsCommittedIdentityCache)lookupVolume(k ntfsVolumeIdentityKey)(ntfsScopeIdentityEntry,bool){
    c.mu.RLock()
    defer c.mu.RUnlock()
    if c.failed{return ntfsScopeIdentityEntry{},false}
    v,ok:=c.scopes.volumes[k]
    if ok{c.hits.Add(1);c.volumeHits.Add(1)}else{c.volumeMisses.Add(1)}
    return v,ok
}
func(c *ntfsCommittedIdentityCache)lookupRoot(k ntfsRootIdentityKey)(ntfsScopeIdentityEntry,bool){
    c.mu.RLock()
    defer c.mu.RUnlock()
    if c.failed{return ntfsScopeIdentityEntry{},false}
    v,ok:=c.scopes.roots[k]
    if ok{c.hits.Add(1);c.rootHits.Add(1)}else{c.rootMisses.Add(1)}
    return v,ok
}

// Called exclusively after an acknowledged SQL COMMIT. Validate the full
// promotion before publishing anything. A contradictory mapping disables
// this accelerator and fails the generation closed; no silent overwrite.
func(c *ntfsCommittedIdentityCache)promoteConfirmed(ctx context.Context)error{
    local,_:=ctx.Value(ntfsObjectCacheContextKey{}).(*ntfsObjectCache)
    scopes,_:=ctx.Value(ntfsScopeIdentityCacheContextKey{}).(*ntfsScopeIdentityCache)
    if local==nil||scopes==nil||local.committed!=c||scopes.committed!=c{
        return errors.New("FI NTFS committed cache: missing transaction ownership")
    }
    if len(local.objects)==0&&len(scopes.volumes)==0&&len(scopes.roots)==0{return nil}
    c.mu.Lock()
    defer c.mu.Unlock()
    fail:=func()error{
        c.failed=true
        c.objects=newNTFSObjectCacheWithLimit(c.objects.maxEntries)
        c.scopes=newNTFSScopeIdentityCache()
        return errors.New("FI NTFS committed cache: conflicting immutable database identity; acceptance withheld")
    }
    if c.failed{return fail()}
    for k,v:=range local.objects{
        if old,ok:=c.objects.objects[k];v.id<=0||ok&&old!=v{return fail()}
    }
    for k,v:=range scopes.volumes{
        if old,ok:=c.scopes.volumes[k];v.id<=0||ok&&old!=v{return fail()}
    }
    for k,v:=range scopes.roots{
        if old,ok:=c.scopes.roots[k];v.id<=0||ok&&old!=v{return fail()}
    }
    // Publish in the local FIFO's actual insertion order, not the
    // randomized map iteration order. Retain the newest committed keys
    // when a large handoff causes eviction.
    for i:=range local.order{
        k:=local.order[(local.nextEviction+i)%len(local.order)]
        v:=local.objects[k]
        if _,ok:=c.objects.objects[k];!ok{c.objects.rememberKey(k,v)}
    }
    for k,v:=range scopes.volumes{
        if len(c.scopes.volumes)<ntfsVolumeCacheMaxEntries{c.scopes.volumes[k]=v}
    }
    for k,v:=range scopes.roots{
        if len(c.scopes.roots)<ntfsRootCacheMaxEntries{c.scopes.roots[k]=v}
    }
    return nil
}
func(c *ntfsCommittedIdentityCache)snapshot()(objects,volumes,roots,hits,evictions int64){
    c.mu.RLock()
    defer c.mu.RUnlock()
    return int64(len(c.objects.objects)),int64(len(c.scopes.volumes)),int64(len(c.scopes.roots)),c.hits.Load(),int64(c.objects.evictions)
}

func(c *ntfsCommittedIdentityCache)lookupCounts()map[string]int64{
    c.mu.RLock()
    defer c.mu.RUnlock()
    return map[string]int64{
        "ntfs_committed_object_hits":c.objectHits.Load(),
        "ntfs_committed_object_capacity":int64(c.objects.maxEntries),
        "ntfs_committed_object_budget_estimated_bytes":int64(c.objects.maxEntries)*ntfsCommittedEntryBudgetBytes,
        "ntfs_committed_object_misses":c.objectMisses.Load(),
        "ntfs_committed_volume_hits":c.volumeHits.Load(),
        "ntfs_committed_volume_misses":c.volumeMisses.Load(),
        "ntfs_committed_root_hits":c.rootHits.Load(),
        "ntfs_committed_root_misses":c.rootMisses.Load(),
    }
}
