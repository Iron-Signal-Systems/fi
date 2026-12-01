// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package usncapture

import (
    "errors"
    "os"
    "path/filepath"
    "strings"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func TestGroupedPublicationCrashAfterPublicManifestBeforeReceiptFailsClosed(t *testing.T){
    store,dir:=groupTestStore(t)
    for i:=uint64(100);i<300;i+=100{
        if err:=store.Append(exampleBatch(store.CaptureCursor(),i,i+100));err!=nil{t.Fatal(err)}
    }
    group,err:=store.PendingPublicationGroup(PublicationGroupLimits{
        MaxSegments:16,MaxRecords:4096,
    })
    if err!=nil||len(group)!=2{t.Fatal(err)}
    publication:=filepath.Join(t.TempDir(),"spool")
    if err:=os.Mkdir(publication,0700);err!=nil{t.Fatal(err)}
    writer,err:=spool.NewDeferredWriter(publication,spool.DefaultBatchSize,
        spool.CollectorIdentity{
            ExecutablePath:"collector-test",
            ExecutableSHA256:strings.Repeat("a",64),
        })
    if err!=nil{t.Fatal(err)}
    if err:=store.BeginGroupedPublication(group);err!=nil{t.Fatal(err)}
    for _,segment:=range group {
        header,err:=OriginalVolumeHeader(segment)
        if err!=nil{t.Fatal(err)}
        if err:=writer.Append("USNVolumeHeader",segment.Batch.ScopeID,header);err!=nil{t.Fatal(err)}
    }
    if err:=writer.Close();err!=nil{t.Fatal(err)}
    committed:=false
    _,err=writer.PublishDeferredVerified(
        func(private []spool.FinalizedBatch)error{
            _,err:=VerifyGroupedVolumeSourcePublication(group,
                make([][]ScopedProjection,len(group)),private)
            return err
        },
        func(_ []spool.FinalizedBatch,_ spool.PublishedGroupProof)error{
            committed=true
            return errors.New("INJECTED CRASH before durable grouped completion receipt")
        },
    )
    if err==nil||!committed{t.Fatal("group completion failure was silently accepted")}
    if store.ProcessingCursor().NextUSN!="100"{
        t.Fatal("partial group completion advanced original processing cursor")
    }
    entries,err:=os.ReadDir(publication)
    if err!=nil||len(entries)!=2 {
        t.Fatalf("fixture did not publish the original data/manifest pair: %d %v",len(entries),err)
    }
    restarted,err:=Open(dir,DefaultMaxPendingBytes)
    if err!=nil{t.Fatal(err)}
    if _,ok,err:=restarted.Next();ok||!errors.Is(err,ErrAmbiguousPublication){
        t.Fatalf("unreceipted group was republished after crash: %t %v",ok,err)
    }
    if _,err:=restarted.PendingPublicationGroup(PublicationGroupLimits{
        MaxSegments:16,MaxRecords:4096,
    });!errors.Is(err,ErrAmbiguousPublication){
        t.Fatalf("new grouped publisher could replay uncertain original source: %v",err)
    }
    if err:=restarted.Append(exampleBatch(restarted.CaptureCursor(),300,400));err!=nil{
        t.Fatalf("independent original USN capture stopped on publication ambiguity: %v",err)
    }
    if restarted.CaptureCursor().NextUSN!="400" ||
        restarted.ProcessingCursor().NextUSN!="100" {
        t.Fatal("ambiguous grouped publication changed capture or processing custody")
    }
}
