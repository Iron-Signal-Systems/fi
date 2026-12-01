// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package ntfs

import(
    "context"
    "crypto/sha256"
    "encoding/binary"
    "encoding/hex"
    "os"
    "path/filepath"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

// This exercises the real Windows handle collector, not a mocked result.
// A worker holds one verified root context while completing two independent
// file observations and their integrated content hashes.
func TestBaselineObserverRetainsRootAndVerifiesEveryFile(t *testing.T){
    root:=t.TempDir()
    content1:=[]byte("FI baseline worker full-file test one")
    content2:=[]byte("FI baseline worker full-file test two")
    first:=filepath.Join(root,"first.txt")
    second:=filepath.Join(root,"second.txt")
    if err:=os.WriteFile(first,content1,0600);err!=nil{t.Fatal(err)}
    if err:=os.WriteFile(second,content2,0600);err!=nil{t.Fatal(err)}
    sacl:=make([]byte,20)
    sacl[0]=1
    binary.LittleEndian.PutUint16(sacl[2:4],0x8000)
    saclCalls:=0
    reader:=func(ctx context.Context,governedRoot string,_ uint64,_ uint16)([]byte,error){
        if ctx==nil||governedRoot!=root{
            t.Fatalf("wrong baseline SACL scope: root=%q",governedRoot)
        }
        saclCalls++
        return append([]byte(nil),sacl...),nil
    }
    worker,err:=OpenBaselineObserver(context.Background(),"scope-retained-root",root,reader)
    if err!=nil{t.Fatal(err)}
    defer worker.Close()
    for _,sample:=range []struct{path string;bytes []byte}{
        {first,content1},{second,content2},
    }{
        observation,err:=worker.Observe(context.Background(),sample.path)
        if err!=nil{t.Fatalf("observe %s: %v",sample.path,err)}
        if observation.ContentHashes==nil||
            observation.ContentHashes.State!=records.ContentHashPresent{
            t.Fatalf("worker failed integrated content collection: %+v",observation.ContentHashes)
        }
        digest:=sha256.Sum256(sample.bytes)
        if observation.ContentHashes.SHA256!=hex.EncodeToString(digest[:]){
            t.Fatalf("worker returned wrong SHA256 for %s",sample.path)
        }
        if err:=ValidateObservation(observation);err!=nil{
            t.Fatalf("unverified worker result %s: %v",sample.path,err)
        }
    }
    if saclCalls!=2{t.Fatalf("SACL authority was skipped: calls=%d",saclCalls)}
    if err:=worker.Close();err!=nil{t.Fatal(err)}
    if _,err:=worker.Observe(context.Background(),first);err==nil{
        t.Fatal("closed worker accepted unverified file")
    }
}

func TestBaselineObserverRejectsOutOfRootTask(t *testing.T){
    root:=t.TempDir()
    elsewhere:=t.TempDir()
    outside:=filepath.Join(elsewhere,"outside.txt")
    if err:=os.WriteFile(outside,[]byte("not in source"),0600);err!=nil{t.Fatal(err)}
    reader:=func(context.Context,string,uint64,uint16)([]byte,error){
        t.Fatal("SACL broker should not read an outside-volume object")
        return nil,nil
    }
    worker,err:=OpenBaselineObserver(context.Background(),"scope-containment",root,reader)
    if err!=nil{t.Fatal(err)}
    defer worker.Close()
    if _,err:=worker.Observe(context.Background(),outside);err==nil{
        t.Fatal("worker bypassed governed-root containment")
    }
}
