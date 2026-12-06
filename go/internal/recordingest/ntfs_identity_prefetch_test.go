// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
	"context"
	"strings"
	"testing"

	"github.com/Iron-Signal-Systems/fi/go/internal/records"
	"github.com/jackc/pgx/v5"
)

type identityPrefetchNoSQLTx struct{ pgx.Tx }

func TestCanonicalNTFSIdentityNumber(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{"0", "0"}, {"0000000000123", "123"}, {"18446744073709551615", "18446744073709551615"},
        {"000","0"},{"+001","1"},{"-0","0"},{"184467440737095516160","184467440737095516160"},
	} {
		got, err := canonicalNTFSIdentityNumber(test.input)
		if err != nil || got != test.want {
			t.Fatalf("canonical %q got=%q err=%v want=%q", test.input, got, err, test.want)
		}
	}
	for _, input := range []string{"", "-1", "not-an-ID", "1.5", "0x123"} {
		if _, err := canonicalNTFSIdentityNumber(input); err == nil {
			t.Fatalf("accepted malformed NTFS identity %q", input)
		}
	}
}

func TestNTFSIdentityPrefetchArrayOrdering(t *testing.T) {
	requests := []*ntfsIdentityPrefetchRequest{
		{key: ntfsIdentityPrefetchKey{volumeID: 2, frn: "100", sequence: "7"}, method: "v1"},
		{key: ntfsIdentityPrefetchKey{volumeID: 3, frn: "101", sequence: "8"}, method: "v2"},
	}
	volumes, frns, sequences, methods := ntfsIdentityPrefetchArrays(requests)
	if len(volumes) != 2 || volumes[0] != 2 || volumes[1] != 3 || frns[0] != "100" || sequences[1] != "8" || methods[0] != "v1" {
		t.Fatalf("batch argument order corrupted: %#v %#v %#v %#v", volumes, frns, sequences, methods)
	}
}

func TestNTFSIdentityPrefetchBounds(t *testing.T) {
	req := &ntfsIdentityPrefetchRequest{key: ntfsIdentityPrefetchKey{volumeID: 1, frn: "4", sequence: "1"}, method: "v1", originals: []records.NTFSObjectIdentity{{MethodVersion: "v1", FileReferenceNumber: "4", SequenceNumber: "1"}}}
	// A nil transaction cannot be used even with a valid cache and context.
	err := prefetchNTFSObjectBatch(context.Background(), nil, newNTFSObjectCache(), []*ntfsIdentityPrefetchRequest{req})
	if err == nil {
		t.Fatal("accepted missing transaction")
	}
	over := make([]*ntfsIdentityPrefetchRequest, ntfsIdentityPrefetchBatchRows+1)
	err = prefetchNTFSObjectBatch(context.Background(), identityPrefetchNoSQLTx{}, newNTFSObjectCache(), over)
	if err == nil || !strings.Contains(err.Error(), "bounds") {
		t.Fatalf("unbounded batch accepted: %v", err)
	}
}

func TestNTFSIdentitySharedFileAndServerBaselineLockOrdering(t *testing.T) {
    // Two parallel SQL transactions may receive these NTFS keys in exactly
    // opposite Windows traversal orders. Their prefetch must converge on
    // the identical numeric (volume, FRN, sequence) order.
    input := []ntfsIdentityPrefetchKey{
        {volumeID:2,frn:"100",sequence:"9"},
        {volumeID:1,frn:"1000",sequence:"3"},
        {volumeID:1,frn:"20",sequence:"10"},
        {volumeID:1,frn:"20",sequence:"2"},
        {volumeID:2,frn:"2",sequence:"1"},
    }
    makeOrder:=func(reverse bool)[]ntfsIdentityPrefetchKey {
        req:=make([]*ntfsIdentityPrefetchRequest,len(input))
        for i:=range input{
            src:=i
            if reverse{src=len(input)-1-i}
            req[i]=&ntfsIdentityPrefetchRequest{key:input[src],method:"windows-file-id-info-ntfs/0.1"}
        }
        sortNTFSIdentityPrefetchRequests(req)
        got:=make([]ntfsIdentityPrefetchKey,len(req))
        for i,x:=range req{got[i]=x.key}
        return got
    }
    a,b:=makeOrder(false),makeOrder(true)
    want:=[]ntfsIdentityPrefetchKey{
        {volumeID:1,frn:"20",sequence:"2"},
        {volumeID:1,frn:"20",sequence:"10"},
        {volumeID:1,frn:"1000",sequence:"3"},
        {volumeID:2,frn:"2",sequence:"1"},
        {volumeID:2,frn:"100",sequence:"9"},
    }
    for i:=range want{
        if a[i]!=want[i]||b[i]!=want[i]{
            t.Fatalf("different lock order from opposite source traversal at %d: left=%+v right=%+v want=%+v",i,a[i],b[i],want[i])
        }
    }
}

func TestNTFSIdentityInsertReturningOnlyReloadsConflicts(t *testing.T){
    key:=func(frn string)ntfsIdentityPrefetchKey{return ntfsIdentityPrefetchKey{volumeID:1,frn:frn,sequence:"7"}}
    missing:=[]*ntfsIdentityPrefetchRequest{{key:key("2"),method:"v1"},{key:key("3"),method:"v1"},{key:key("4"),method:"v1"}}
    existing:=map[ntfsIdentityPrefetchKey]ntfsIdentityPrefetchResult{key("1"):{id:11,method:"v1"}}
    inserted:=map[ntfsIdentityPrefetchKey]ntfsIdentityPrefetchResult{key("4"):{id:14,method:"v1"},key("2"):{id:12,method:"v1"}}
    conflicts,err:=mergeNTFSInsertedIdentities(existing,missing,inserted)
    if err!=nil||len(conflicts)!=1||conflicts[0].key!=key("3")||len(existing)!=3||existing[key("4")].id!=14{
        t.Fatalf("inserted IDs or conflict roster incorrect: %v %v",conflicts,err)
    }
    for _,bad:=range []map[ntfsIdentityPrefetchKey]ntfsIdentityPrefetchResult{
        {key("999"):{id:99,method:"v1"}},
        {key("3"):{id:13,method:"wrong"}},
        {key("3"):{id:0,method:"v1"}},
    }{
        if _,err:=mergeNTFSInsertedIdentities(existing,missing[1:2],bad);err==nil{t.Fatal("invalid returning roster accepted")}
        if len(existing)!=3{t.Fatal("invalid returning roster mutated cache candidates")}
    }
}

func BenchmarkCanonicalNTFSIdentityNumber(b *testing.B){
    for _,value:=range []string{"18446744073709551615","0000000000123"}{
        b.Run(value,func(b *testing.B){
            b.ReportAllocs()
            for i:=0;i<b.N;i++{if _,err:=canonicalNTFSIdentityNumber(value);err!=nil{b.Fatal(err)}}
        })
    }
}

func TestNTFSPrefetchAvoidsRepeatedPendingCacheMisses(t *testing.T){
    committed:=newNTFSCommittedIdentityCache()
    _,cache,_:=committedNTFSTestContext(committed)
    byKey:=make(map[ntfsIdentityPrefetchKey]*ntfsIdentityPrefetchRequest)
    var requests []*ntfsIdentityPrefetchRequest
    identity:=ntfsCacheTestIdentity("v1")
    for i:=0;i<8192;i++{
        if err:=queueNTFSIdentityPrefetch(cache,10,identity,byKey,&requests);err!=nil{t.Fatal(err)}
    }
    if len(requests)!=1||len(requests[0].originals)!=1||cache.misses!=1||
        committed.lookupCounts()["ntfs_committed_object_misses"]!=1{
        t.Fatal("repeated pending identity repeated the cache miss or alias allocation")
    }
    alias:=identity
    alias.FileReferenceNumber="000"+identity.FileReferenceNumber
    if err:=queueNTFSIdentityPrefetch(cache,10,alias,byKey,&requests);err!=nil{t.Fatal(err)}
    if len(requests)!=1||len(requests[0].originals)!=2{
        t.Fatal("numeric alias lost or duplicated SQL request")
    }
    alias.MethodVersion="conflicting"
    if err:=queueNTFSIdentityPrefetch(cache,10,alias,byKey,&requests);err==nil{
        t.Fatal("pending identity method conflict ignored")
    }
    if err:=queueNTFSIdentityPrefetch(cache,11,identity,byKey,&requests);err!=nil{t.Fatal(err)}
    if len(requests)!=2{t.Fatal("distinct volume identity collapsed")}
}
