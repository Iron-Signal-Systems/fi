// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package securityevent

import (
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
