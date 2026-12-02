// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build !windows

package spool

import (
 "context"
 "errors"
 "io"
 "path/filepath"
 "sync"
)

type localBoundary struct{ token chan struct{};refs int }
var localBoundaries=struct{sync.Mutex;entries map[string]*localBoundary}{entries:make(map[string]*localBoundary)}
type processPublishBoundaryGuard struct{key string;entry *localBoundary;once sync.Once}

func releaseLocalReference(key string,entry *localBoundary){
 localBoundaries.Lock()
 defer localBoundaries.Unlock()
 entry.refs--
 if entry.refs==0{delete(localBoundaries.entries,key)}
}

func AcquirePublishBoundary(spoolDir string)(io.Closer,error){
 return AcquirePublishBoundaryContext(context.Background(),spoolDir)
}

// Portable tests preserve producer-local serialization rather than a global
// process lock. The deployed Windows implementation uses a native byte lock.
func AcquirePublishBoundaryContext(ctx context.Context,spoolDir string)(io.Closer,error){
 if ctx==nil||spoolDir==""{return nil,errors.New("FI publication context and spool required")}
 if err:=ctx.Err();err!=nil{return nil,err}
 key,err:=filepath.Abs(spoolDir)
 if err!=nil{return nil,err}
 localBoundaries.Lock()
 entry:=localBoundaries.entries[key]
 if entry==nil{entry=&localBoundary{token:make(chan struct{},1)};localBoundaries.entries[key]=entry}
 entry.refs++
 localBoundaries.Unlock()
 select{
 case entry.token<-struct{}{}:
  if err:=ctx.Err();err!=nil{<-entry.token;releaseLocalReference(key,entry);return nil,err}
  return &processPublishBoundaryGuard{key:key,entry:entry},nil
 case <-ctx.Done():
  releaseLocalReference(key,entry);return nil,ctx.Err()
 }
}
func (g *processPublishBoundaryGuard) Close()error{
 if g==nil{return nil}
 g.once.Do(func(){<-g.entry.token;releaseLocalReference(g.key,g.entry)})
 return nil
}
