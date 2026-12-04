// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package securityevent

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestSubscriptionStartRequiresExplicitContinuityAuthority(t *testing.T){
	for _,tc:=range []struct{bookmark string; oldest bool; want uintptr; fail bool}{
		{"",false,0,true},
		{"",true,evtSubscribeOldest|evtSubscribeStrict,false},
		{"<BookmarkList/>",false,evtSubscribeAfterBookmark|evtSubscribeStrict,false},
		{"<BookmarkList/>",true,0,true},
		{"bad\x00bookmark",false,0,true},
		{strings.Repeat("x",int(maximumRenderedEventXMLBytes)+1),false,0,true},
	}{
		got,err:=subscriptionStart(tc.bookmark,tc.oldest)
		if (err!=nil)!=tc.fail||got!=tc.want{t.Fatalf("oldest %v length %d: got %x %v",tc.oldest,len(tc.bookmark),got,err)}
	}
}

func TestSecuritySubscriptionRetainsExistingSourceEventIDs(t *testing.T){
	for _,id:=range []string{"4656","4663","4660","4664","4670","4907","5145","1102","4719"}{
		if !strings.Contains(securitySubscriptionQuery,"EventID="+id){t.Fatalf("missing source event %s",id)}
	}
}


func TestSecurityCaptureChunksPreserveOrderAndNativeBookmark(t *testing.T){
 events:=[]CapturedSecurityEvent{{RawXML:"aaa"},{RawXML:"bb"},{RawXML:"cccc"},{RawXML:"d"}}
 var boundaries []int
 var batches []CapturedSecurityBatch
 mark:=func(i int)(string,error){boundaries=append(boundaries,i);return fmt.Sprint(i),nil}
 persist:=func(b CapturedSecurityBatch)error{batches=append(batches,b);return nil}
 n,err:=persistCapturedSecurityChunks(context.Background(),events,5,mark,persist)
 if err!=nil||n!=4||!reflect.DeepEqual(boundaries,[]int{1,3})||len(batches)!=2||
  !reflect.DeepEqual(batches[0].Events,events[:2])||!reflect.DeepEqual(batches[1].Events,events[2:])||batches[0].BookmarkXML!="1"||batches[1].BookmarkXML!="3"{t.Fatalf("chunk boundary: %d %v %+v",n,err,batches)}
 boundaries=nil
 batches=nil
 n,err=persistCapturedSecurityChunks(context.Background(),events,32,mark,persist)
 if err!=nil||n!=4||!reflect.DeepEqual(boundaries,[]int{3})||len(batches)!=1{t.Fatalf("ordinary batch was split: %d %v %+v",n,err,batches)}
}

func TestSecurityCaptureChunksStopAtLastDurableCommit(t *testing.T){
 events:=[]CapturedSecurityEvent{{RawXML:"aa"},{RawXML:"bb"},{RawXML:"cc"}}
 var boundaries []int
 failure:=errors.New("durable write failed")
 n,err:=persistCapturedSecurityChunks(context.Background(),events,2,
  func(i int)(string,error){boundaries=append(boundaries,i);return fmt.Sprint(i),nil},
  func(b CapturedSecurityBatch)error{if b.BookmarkXML=="1"{return failure};return nil})
 if !errors.Is(err,failure)||n!=1||!reflect.DeepEqual(boundaries,[]int{0,1}){t.Fatalf("advanced after failure: %d %v %v",n,err,boundaries)}
 boundaries=nil
 n,err=persistCapturedSecurityChunks(context.Background(),events,1,func(i int)(string,error){boundaries=append(boundaries,i);return fmt.Sprint(i),nil},func(CapturedSecurityBatch)error{t.Fatal("oversized event delivered");return nil})
 if err==nil||n!=0||len(boundaries)!=0{t.Fatalf("oversized batch advanced: %d %v",n,err)}
}
