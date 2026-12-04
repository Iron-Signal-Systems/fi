// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package securityevent

import (
	"context"
	"errors"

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
	ready()
	for{
		_,err:=sub.CaptureBatch(ctx,func(b CapturedSecurityBatch)error{
			batch:=securitycapture.Batch{BookmarkXML:b.BookmarkXML,Events:make([]securitycapture.Event,len(b.Events))}
			for i,e:=range b.Events{batch.Events[i]=securitycapture.Event{RawXML:e.RawXML,CapturedUTC:e.CapturedUTC}}
			if !bounded{return store.Append(batch)}
			commit,err:=store.PrepareAppend(batch)
			if err!=nil{return err}
			return ficustody.RetryCapacityDenial(ctx,commit)
		})
		if err!=nil{return err}
	}
}
