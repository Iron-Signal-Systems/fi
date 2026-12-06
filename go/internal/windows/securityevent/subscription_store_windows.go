// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package securityevent

import (
	"context"
	"errors"
	"time"

	"github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
	"github.com/Iron-Signal-Systems/fi/go/internal/securitycapture"
)

// CaptureSecurityToStore connects the native subscription to the immutable
// raw custody boundary only. It does not parse/project, prune, release or
// publish source evidence, or establish an installer/service identity.
func CaptureSecurityToStore(ctx context.Context, store *securitycapture.Store, explicitOldest bool)error{
	return CaptureSecurityToStoreReady(ctx,store,explicitOldest,func(){})
}

// Ready is signaled only after native strict subscription admission.
func CaptureSecurityToStoreReady(ctx context.Context,store *securitycapture.Store,explicitOldest bool,ready func())error{
	return captureSecurityToStoreReady(ctx,store,explicitOldest,ready,false)
}

// Bounded capture retries only explicit non-mutating authority denials,
// inside the subscription callback so the exact rendered batch/bookmark
// remains in memory and EvtNext cannot advance to a later batch.
func CaptureBoundedSecurityToStoreReady(ctx context.Context,store *securitycapture.Store,explicitOldest bool,ready func())error{
	return captureSecurityToStoreReady(ctx,store,explicitOldest,ready,true)
}

func captureSecurityToStoreReady(ctx context.Context,store *securitycapture.Store,explicitOldest bool,ready func(),bounded bool)error{
	if ctx==nil||store==nil||ready==nil{return errors.New("Security capture requires context and private store")}
	cursor:=store.Cursor()
	sub,err:=OpenSecuritySubscription(cursor.BookmarkXML,explicitOldest&&cursor.Sequence==0)
	if err!=nil{return err}
	defer sub.Close()
	toBatch:=func(b CapturedSecurityBatch)securitycapture.Batch{
		batch:=securitycapture.Batch{BookmarkXML:b.BookmarkXML,Events:make([]securitycapture.Event,len(b.Events))}
		for i,e:=range b.Events{batch.Events[i]=securitycapture.Event{RawXML:e.RawXML,CapturedUTC:e.CapturedUTC}}
		return batch
	}
	if !bounded{
		ready()
		for{
			if _,err:=sub.CaptureBatch(ctx,func(b CapturedSecurityBatch)error{return store.Append(toBatch(b))});err!=nil{return err}
		}
	}
	acc,err:=securitycapture.NewAccumulator(func(b securitycapture.Batch)error{
		commit,err:=store.PrepareAppend(b)
		if err!=nil{return err}
		return ficustody.RetryCapacityDenial(ctx,commit)
	})
	if err!=nil{return err}
	ready()
	for{
		deadline:=acc.Deadline()
		if !deadline.IsZero()&&!time.Now().Before(deadline){
			if err:=acc.Flush();err!=nil{return err}
			continue
		}
		_,err:=sub.captureBatchUntil(ctx,deadline,func(b CapturedSecurityBatch)error{
			return acc.Add(time.Now(),toBatch(b))
		})
		if err!=nil{return err}
		// An idle deadline flushes a partial segment without waiting for
		// a later event. On cancellation or any failure, uncommitted
		// chunks remain replayable from the last durable native bookmark.
	}
}
