// Copyright (c) 2026 John Joseph Wood. All rights reserved.
package recordingest

import (
    "context"
    "testing"
    "sync"
)

func committedNTFSTestContext(c *ntfsCommittedIdentityCache)(context.Context,*ntfsObjectCache,*ntfsScopeIdentityCache){
    objects,scopes:=newNTFSObjectCache(),newNTFSScopeIdentityCache()
    ctx:=context.WithValue(context.Background(),ntfsObjectCacheContextKey{},objects)
    ctx=context.WithValue(ctx,ntfsScopeIdentityCacheContextKey{},scopes)
    c.attach(ctx)
    return ctx,objects,scopes
}
func TestNTFSCommittedCacheIsolationAndReuse(t *testing.T){
    c:=newNTFSCommittedIdentityCache()
    ctx,a,scopes:=committedNTFSTestContext(c)
    _,b,other:=committedNTFSTestContext(c)
    v:=scopeCacheTestVolume("v1")
    root:=scopeCacheTestRoot()
    obj:=ntfsCacheTestIdentity("method-v1")
    requested,resolved:=[]byte("requested"),[]byte("resolved")
    a.remember(10,obj,42)
    scopes.rememberVolume("source-a",v,10)
    scopes.rememberRoot("source-a",10,42,root,requested,resolved,71)
    if _,found,_:=b.lookup(10,obj);found{t.Fatal("uncommitted object escaped")}
    if _,found,_:=other.lookupVolume("source-a",v);found{t.Fatal("uncommitted volume escaped")}
    if _,found,_:=other.lookupRoot("source-a",10,42,root,requested,resolved);found{t.Fatal("uncommitted root escaped")}
    if err:=c.promoteConfirmed(ctx);err!=nil{t.Fatal(err)}
    if got,found,err:=b.lookup(10,obj);err!=nil||!found||got!=42{t.Fatalf("committed object: %d %t %v",got,found,err)}
    if got,found,err:=other.lookupVolume("source-a",v);err!=nil||!found||got!=10{t.Fatal("committed volume missing")}
    if got,found,err:=other.lookupRoot("source-a",10,42,root,requested,resolved);err!=nil||!found||got!=71{t.Fatal("committed root missing")}
    if _,found,_:=other.lookupVolume("source-b",v);found{t.Fatal("volume crossed source")}
    if _,found,_:=b.lookup(11,obj);found{t.Fatal("object crossed volume")}
    if _,found,_:=other.lookupRoot("source-a",10,42,root,[]byte("different"),resolved);found{t.Fatal("root crossed exact path")}
    _,fresh,_:=committedNTFSTestContext(c)
    obj.MethodVersion="conflicting"
    if _,found,err:=fresh.lookup(10,obj);!found||err==nil{t.Fatal("shared method conflict ignored")}
    // A rolled-back transaction is discarded without promotion.
    _,rolled,_:=committedNTFSTestContext(c)
    obj.MethodVersion="method-v1";obj.FileReferenceNumber="987654"
    rolled.remember(10,obj,99)
    if _,found,_:=fresh.lookup(10,obj);found{t.Fatal("rolled-back identity escaped")}
}
func TestNTFSCommittedCacheConcurrentReadersAndPromotion(t *testing.T){
    c:=newNTFSCommittedIdentityCache()
    var wg sync.WaitGroup
    for i:=0;i<8;i++{
        wg.Add(1)
        go func(){
            defer wg.Done()
            for j:=0;j<32;j++{
                ctx,local,_:=committedNTFSTestContext(c)
                obj:=ntfsCacheTestIdentity("v1")
                if _,found,err:=local.lookup(10,obj);err!=nil{t.Error(err);return}else if !found{local.remember(10,obj,42)}
                if err:=c.promoteConfirmed(ctx);err!=nil{t.Error(err);return}
            }
        }()
    }
    wg.Wait()
    objects,_,_,hits,_:=c.snapshot()
    if objects!=1||hits==0{t.Fatalf("committed cache objects=%d hits=%d",objects,hits)}
    ctx,local,_:=committedNTFSTestContext(c)
    local.remember(10,ntfsCacheTestIdentity("v1"),999)
    if err:=c.promoteConfirmed(ctx);err==nil{t.Fatal("conflicting committed identity accepted")}
    objects,_,_,_,_=c.snapshot()
    if objects!=0{t.Fatal("conflicted accelerator not invalidated")}
}

func TestNTFSCommittedPromotionRetainsInsertionOrder(t *testing.T){
    c:=newNTFSCommittedIdentityCache()
    ctx,local,_:=committedNTFSTestContext(c)
    obj:=ntfsCacheTestIdentity("v1")
    for i,frn:=range []string{"8","3","9","2","7"}{
        obj.FileReferenceNumber=frn
        local.remember(10,obj,int64(i+1))
    }
    if err:=c.promoteConfirmed(ctx);err!=nil{t.Fatal(err)}
    if len(c.objects.order)!=len(local.order){t.Fatal("promotion dropped identity")}
    for i,key:=range local.order{
        if c.objects.order[i]!=key{t.Fatal("promotion randomized FIFO order")}
    }
    _,fresh,scopes:=committedNTFSTestContext(c)
    obj.FileReferenceNumber="8"
    if _,found,err:=fresh.lookup(10,obj);err!=nil||!found{t.Fatal("promoted object absent")}
    obj.FileReferenceNumber="99"
    if _,found,err:=fresh.lookup(10,obj);err!=nil||found{t.Fatal("unexpected object")}
    if _,found,err:=scopes.lookupVolume("source-a",scopeCacheTestVolume("v1"));err!=nil||found{t.Fatal("unexpected volume")}
    counts:=c.lookupCounts()
    if counts["ntfs_committed_object_hits"]!=1||counts["ntfs_committed_object_misses"]!=1||
        counts["ntfs_committed_volume_misses"]!=1||counts["ntfs_committed_root_misses"]!=0{
        t.Fatalf("cache counters mixed identity types: %+v",counts)
    }
}
