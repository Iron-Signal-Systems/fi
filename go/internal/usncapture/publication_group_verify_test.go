// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package usncapture

import (
    "os"
    "path/filepath"
    "strings"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func TestPrivateGroupedUSNVerificationRejectsMissingAndReorderedIntervals(t *testing.T) {
    store,_:=exampleStore(t,DefaultMaxPendingBytes)
    for i:=uint64(100);i<300;i+=100{
        if err:=store.Append(exampleBatch(exampleAnchor(),i,i+100));err!=nil{t.Fatal(err)}
    }
    group,err:=store.PendingPublicationGroup(PublicationGroupLimits{
        MaxSegments:16,MaxRecords:4096,
    })
    if err!=nil||len(group)!=2{t.Fatal(err)}

    for _,tc:=range []struct{
        name string
        order []int
    }{
        {"missing-original",[]int{0}},
        {"reversed-original",[]int{1,0}},
    } {
        t.Run(tc.name,func(t *testing.T){
            dir:=filepath.Join(t.TempDir(),"spool")
            if err:=os.MkdirAll(dir,0700);err!=nil{t.Fatal(err)}
            writer,err:=spool.NewDeferredWriter(dir,spool.DefaultBatchSize,
                spool.CollectorIdentity{
                    ExecutablePath:"collector-test",
                    ExecutableSHA256:strings.Repeat("a",64),
                })
            if err!=nil{t.Fatal(err)}
            for _,which:=range tc.order{
                seg:=group[which]
                header,err:=OriginalVolumeHeader(seg)
                if err!=nil{t.Fatal(err)}
                if err:=writer.Append("USNVolumeHeader",seg.Batch.ScopeID,header);err!=nil{t.Fatal(err)}
            }
            if err:=writer.Close();err!=nil{t.Fatal(err)}
            _,err=VerifyGroupedVolumeSourcePublication(group,
                make([][]ScopedProjection,len(group)),writer.FinalizedBatches())
            if err==nil{t.Fatal("grouped verifier accepted incomplete or reordered immutable USN source")}
            if entries,err:=os.ReadDir(dir);err!=nil||len(entries)!=0{
                t.Fatalf("failed source verification exposed transport to sender: %d %v",len(entries),err)
            }
        })
    }
}

func TestPrivateGroupedUSNVerificationRejectsExtraSourceRecord(t *testing.T) {
    store,_:=exampleStore(t,DefaultMaxPendingBytes)
    if err:=store.Append(exampleBatch(exampleAnchor(),100,200));err!=nil{t.Fatal(err)}
    group,err:=store.PendingPublicationGroup(PublicationGroupLimits{
        MaxSegments:16,MaxRecords:4096,
    })
    if err!=nil{t.Fatal(err)}
    dir:=filepath.Join(t.TempDir(),"spool")
    if err:=os.MkdirAll(dir,0700);err!=nil{t.Fatal(err)}
    writer,err:=spool.NewDeferredWriter(dir,spool.DefaultBatchSize,
        spool.CollectorIdentity{
            ExecutablePath:"collector-test",ExecutableSHA256:strings.Repeat("a",64),
        })
    if err!=nil{t.Fatal(err)}
    header,err:=OriginalVolumeHeader(group[0])
    if err!=nil{t.Fatal(err)}
    for i:=0;i<2;i++{
        if err:=writer.Append("USNVolumeHeader",group[0].Batch.ScopeID,header);err!=nil{
            t.Fatal(err)
        }
    }
    if err:=writer.Close();err!=nil{t.Fatal(err)}
    if _,err:=VerifyGroupedVolumeSourcePublication(group,
        make([][]ScopedProjection,len(group)),writer.FinalizedBatches());err==nil{
        t.Fatal("extra source header would have been admitted to SoR")
    }
}
