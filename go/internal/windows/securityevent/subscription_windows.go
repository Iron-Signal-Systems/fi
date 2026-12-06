// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package securityevent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	evtSubscribeOldest = 2
	evtSubscribeAfterBookmark = 3
	evtSubscribeStrict = 0x10000
	evtRenderBookmark = 2
	securitySubscriptionBatch = 32
	// Normally all 32 events fit. Limit exceptional batches by source XML
	// bytes as well, before committing indivisible raw custody segments.
	securitySubscriptionChunkBytes = 2 << 20
	subscriptionWaitTimeout = 258
	subscriptionErrorTimeout = syscall.Errno(1460)
	// Match the existing configured Security source selection, before scope
	// selection. Do not exclude service accounts, processes or access masks.
	securitySubscriptionQuery = "*[System[(EventID=4656 or EventID=4663 or EventID=4660 or EventID=4664 or EventID=4670 or EventID=4907 or EventID=5145 or EventID=1102 or EventID=4719)]]"
)

var (
	procEvtSubscribe = wevtapi.NewProc("EvtSubscribe")
	procEvtCreateBookmark = wevtapi.NewProc("EvtCreateBookmark")
	procEvtUpdateBookmark = wevtapi.NewProc("EvtUpdateBookmark")
	subscriptionKernel32 = syscall.NewLazyDLL("kernel32.dll")
	procSubscriptionCreateEvent = subscriptionKernel32.NewProc("CreateEventW")
	procSubscriptionWait = subscriptionKernel32.NewProc("WaitForSingleObject")
)

type CapturedSecurityEvent struct {
	RawXML string
	CapturedUTC time.Time
}

type CapturedSecurityBatch struct {
	Events []CapturedSecurityEvent
	// Exact native bookmark after the final event. A durable sink must
	// commit this and the entire batch as one recoverable transition.
	BookmarkXML string
}

// SecuritySubscription has one owning capture loop. It is not concurrently
// callable. Parsing, scope selection and spool verification belong downstream.
// On a failure the caller must close it and resume only from the last durable
// bookmark; a failed delivery is never followed by a later delivery.
type SecuritySubscription struct {
	handle uintptr
	bookmark uintptr
	signal uintptr
	draining bool
	failed bool
}

func subscriptionStart(bookmarkXML string, explicitOldest bool) (uintptr,error) {
	if bookmarkXML=="" {
		if !explicitOldest{return 0,errors.New("Security subscription requires a durable bookmark or explicit oldest-record bootstrap")}
		return evtSubscribeOldest|evtSubscribeStrict,nil
	}
	if explicitOldest{return 0,errors.New("Security subscription has conflicting bootstrap and recovery authority")}
	if len(bookmarkXML)>int(maximumRenderedEventXMLBytes)||strings.ContainsRune(bookmarkXML,0){
		return 0,errors.New("invalid bounded Security bookmark XML")
	}
	return evtSubscribeAfterBookmark|evtSubscribeStrict,nil
}

// OpenSecuritySubscription opens a persistent native pull subscription.
// Strict recovery never substitutes an approximate bookmark or silently
// starts at the current end of the log. The caller must record continuity
// faults explicitly before considering any authorized rebootstrap.
func OpenSecuritySubscription(bookmarkXML string, explicitOldest bool) (*SecuritySubscription,error) {
	flags,err:=subscriptionStart(bookmarkXML,explicitOldest)
	if err!=nil{return nil,err}
	channel,err:=syscall.UTF16PtrFromString(securityChannel)
	if err!=nil{return nil,err}
	query,err:=syscall.UTF16PtrFromString(securitySubscriptionQuery)
	if err!=nil{return nil,err}
	var bookmarkText *uint16
	if bookmarkXML!=""{
		bookmarkText,err=syscall.UTF16PtrFromString(bookmarkXML)
		if err!=nil{return nil,err}
	}
	bookmark,_,callErr:=procEvtCreateBookmark.Call(uintptr(unsafe.Pointer(bookmarkText)))
	if bookmark==0{return nil,windowsCallError("EvtCreateBookmark(Security)",callErr)}
	// Auto-reset event avoids resetting a new notification after a drain.
	signal,_,callErr:=procSubscriptionCreateEvent.Call(0,0,0,0)
	if signal==0{
		procEvtClose.Call(bookmark)
		return nil,windowsCallError("CreateEventW(Security subscription)",callErr)
	}
	var startBookmark uintptr
	if bookmarkXML!=""{startBookmark=bookmark}
	handle,_,callErr:=procEvtSubscribe.Call(0,signal,uintptr(unsafe.Pointer(channel)),
		uintptr(unsafe.Pointer(query)),startBookmark,0,0,flags)
	if handle==0{
		syscall.CloseHandle(syscall.Handle(signal))
		procEvtClose.Call(bookmark)
		return nil,windowsCallError("EvtSubscribe(Security strict pull)",callErr)
	}
	return &SecuritySubscription{handle:handle,bookmark:bookmark,signal:signal,draining:true},nil
}

func (s *SecuritySubscription) Close() {
	if s==nil{return}
	if s.handle!=0{procEvtClose.Call(s.handle);s.handle=0}
	if s.bookmark!=0{procEvtClose.Call(s.bookmark);s.bookmark=0}
	if s.signal!=0{syscall.CloseHandle(syscall.Handle(s.signal));s.signal=0}
}

func (s *SecuritySubscription) CaptureBatch(ctx context.Context,persist func(CapturedSecurityBatch)error)(int,error){
 return s.captureBatchUntil(ctx,time.Time{},persist)
}

// A bounded accumulator supplies its pending segment deadline. An idle
// deadline returns without consuming another native event or poisoning
// the subscription. The caller commits the accumulated segment before
// another read; cancellation still resumes from the durable store cursor.
func (s *SecuritySubscription) captureBatchUntil(ctx context.Context,deadline time.Time,persist func(CapturedSecurityBatch)error)(int,error){
	if s==nil||s.handle==0||s.failed||ctx==nil||persist==nil{
		return 0,errors.New("Security subscription is not available for durable capture")
	}
	for {
		if err:=ctx.Err();err!=nil{return 0,err}
		if !deadline.IsZero()&&!time.Now().Before(deadline){return 0,nil}
		if !s.draining{
			waitMS:=uintptr(250)
			if !deadline.IsZero(){
				remaining:=time.Until(deadline)
				if remaining<=0{return 0,nil}
				waitMS=uintptr(min(int64(waitMS),int64((remaining+time.Millisecond-1)/time.Millisecond)))
			}
			wait,_,callErr:=procSubscriptionWait.Call(s.signal,waitMS)
			switch wait {
			case 0:s.draining=true
			case subscriptionWaitTimeout:continue
			default:s.failed=true;return 0,windowsCallError("WaitForSingleObject(Security subscription)",callErr)
			}
		}
		if !deadline.IsZero()&&!time.Now().Before(deadline){return 0,nil}
		n,err:=s.captureAvailable(ctx,persist)
		if err!=nil{s.failed=true;return 0,err}
		if n>0{return n,nil}
		s.draining=false
	}
}

func (s *SecuritySubscription) captureAvailable(ctx context.Context,persist func(CapturedSecurityBatch)error)(int,error){
	var handles [securitySubscriptionBatch]uintptr
	var count uint32
	ok,_,callErr:=procEvtNext.Call(s.handle,uintptr(len(handles)),uintptr(unsafe.Pointer(&handles[0])),
		0,0,uintptr(unsafe.Pointer(&count)))
	// All returned handles are closed on every path, including render or
	// sink failure. The owning subscription is then poisoned.
	defer func(){for _,h:=range handles{if h!=0{procEvtClose.Call(h)}}}()
	if ok==0{
		if errors.Is(callErr,errorNoMoreItems)||errors.Is(callErr,subscriptionErrorTimeout){return 0,nil}
		return 0,windowsCallError("EvtNext(Security subscription)",callErr)
	}
	if count==0||count>uint32(len(handles)){return 0,errors.New("invalid Security subscription event count")}
	batch:=CapturedSecurityBatch{Events:make([]CapturedSecurityEvent,0,count)}
	for _,h:=range handles[:count]{
		if h==0{return 0,errors.New("missing Security subscription event handle")}
		if err:=ctx.Err();err!=nil{return 0,err}
		raw,err:=renderEventXML(h)
		if err!=nil{return 0,err}
		batch.Events=append(batch.Events,CapturedSecurityEvent{raw,time.Now().UTC()})
	}
	return persistCapturedSecurityChunks(ctx,batch.Events,securitySubscriptionChunkBytes,func(last int)(string,error){
		ok,_,callErr:=procEvtUpdateBookmark.Call(s.bookmark,handles[last])
		if ok==0{return "",windowsCallError("EvtUpdateBookmark(Security)",callErr)}
		return renderSubscriptionBookmark(s.bookmark)
	},persist)
}

// The native read may contain several independent durable segments.
 // Persist in order, obtain the exact native bookmark of each final event,
 // and never deliver a later segment after a failed persistence attempt.
 // A subsequent strict subscription resumes from the store's last commit.
func persistCapturedSecurityChunks(ctx context.Context,events []CapturedSecurityEvent,maxBytes int,bookmark func(int)(string,error),persist func(CapturedSecurityBatch)error)(int,error){
 if ctx==nil||len(events)==0||len(events)>securitySubscriptionBatch||maxBytes<=0||bookmark==nil||persist==nil{return 0,errors.New("invalid Security capture chunk authority")}
 for _,e:=range events{if len(e.RawXML)==0||len(e.RawXML)>maxBytes{return 0,errors.New("Security event exceeds native capture chunk bound")}}
 committed:=0
 for committed<len(events){
  if err:=ctx.Err();err!=nil{return committed,err}
  end,n:=committed,0
  for end<len(events)&&len(events[end].RawXML)<=maxBytes-n{
   n+=len(events[end].RawXML)
   end++
  }
  mark,err:=bookmark(end-1)
  if err!=nil{return committed,err}
  if mark==""{return committed,errors.New("empty Security chunk bookmark")}
  if err:=ctx.Err();err!=nil{return committed,err}
  if err:=persist(CapturedSecurityBatch{Events:events[committed:end:end],BookmarkXML:mark});err!=nil{
   return committed,fmt.Errorf("durable Security capture failed: %w",err)
  }
  committed=end
 }
 return committed,nil
}

func renderSubscriptionBookmark(bookmark uintptr)(string,error){
	var used,properties uint32
	ok,_,callErr:=procEvtRender.Call(0,bookmark,evtRenderBookmark,0,0,
		uintptr(unsafe.Pointer(&used)),uintptr(unsafe.Pointer(&properties)))
	if ok!=0||!errors.Is(callErr,errorInsufficientBuffer){
		return "",windowsCallError("EvtRender(Security bookmark size)",callErr)
	}
	units,err:=renderedEventXMLBufferUnits(used)
	if err!=nil{return "",err}
	buf:=make([]uint16,units)
	ok,_,callErr=procEvtRender.Call(0,bookmark,evtRenderBookmark,uintptr(len(buf)*2),
		uintptr(unsafe.Pointer(&buf[0])),uintptr(unsafe.Pointer(&used)),uintptr(unsafe.Pointer(&properties)))
	if ok==0{return "",windowsCallError("EvtRender(Security bookmark)",callErr)}
	if used>uint32(len(buf)*2)||used<2{return "",errors.New("invalid rendered Security bookmark size")}
	raw:=syscall.UTF16ToString(buf)
	if raw==""{return "",errors.New("empty rendered Security bookmark")}
	return raw,nil
}
