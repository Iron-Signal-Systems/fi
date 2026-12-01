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

// groupTestStore uses the production physical-volume capture scope, not the
// generic queue test scope which is intentionally not a physical NTFS volume.
func groupTestStore(t *testing.T) (*Store,string) {
    t.Helper()
    anchor:=exampleAnchor()
    scope,err:=VolumeCaptureScopeID(anchor.VolumeIdentity)
    if err!=nil{t.Fatal(err)}
    anchor.ScopeID=scope
    dir:=filepath.Join(t.TempDir(),"capture")
    if err:=Initialize(dir,anchor);err!=nil{t.Fatal(err)}
    store,err:=Open(dir,DefaultMaxPendingBytes)
    if err!=nil{t.Fatal(err)}
    return store,dir
}

func verifyAndCommitGroupedSourceInTest(
    t *testing.T, store *Store, group []Segment, publishedDir string,
) []spool.FinalizedBatch {
    t.Helper()
    if err:=os.MkdirAll(publishedDir,0700);err!=nil{t.Fatal(err)}
    writer,err:=spool.NewDeferredWriter(publishedDir,spool.DefaultBatchSize,
        spool.CollectorIdentity{
            ExecutablePath:"collector-test",
            ExecutableSHA256:strings.Repeat("a",64),
        })
    if err!=nil{t.Fatal(err)}
    if err:=store.BeginGroupedPublication(group);err!=nil{t.Fatal(err)}
    emptyProjections:=make([][]ScopedProjection,len(group))
    for _,segment:=range group{
        header,err:=OriginalVolumeHeader(segment)
        if err!=nil{t.Fatal(err)}
        if err:=writer.Append("USNVolumeHeader",segment.Batch.ScopeID,header);err!=nil{t.Fatal(err)}
    }
    if err:=writer.Close();err!=nil{t.Fatal(err)}
    var proof GroupedPublicationProof
    published,err:=writer.PublishDeferredVerified(
        func(private []spool.FinalizedBatch) error {
            p,err:=VerifyGroupedVolumeSourcePublication(group,emptyProjections,private)
            if err==nil{
                proof=p
                if early:=store.CommitProcessedGroup(group,p,spool.PublishedGroupProof{});early==nil{
                    t.Fatal("private verification without sender publication advanced processed cursor")
                }
                if store.ProcessingCursor().NextUSN!=group[0].Batch.StartUSN{
                    t.Fatal("private-only source proof changed original processing cursor")
                }
            }
            return err
        },
        func(_ []spool.FinalizedBatch,published spool.PublishedGroupProof) error {
            return store.CommitProcessedGroup(group,proof,published)
        },
    )
    if err!=nil{t.Fatal(err)}
    return published
}

func TestVerifiedGroupedUSNSourceCompletesAndRestartsWithoutSenderSpool(t *testing.T) {
    store,dir:=groupTestStore(t)
    for i:=uint64(100);i<300;i+=100{
        if err:=store.Append(exampleBatch(store.CaptureCursor(),i,i+100));err!=nil{t.Fatal(err)}
    }
    group,err:=store.PendingPublicationGroup(PublicationGroupLimits{
        MaxSegments:16,MaxRecords:4096,
    })
    if err!=nil||len(group)!=2{t.Fatalf("expected 2 original sources: %d %v",len(group),err)}
    published:=verifyAndCommitGroupedSourceInTest(t,store,group,filepath.Join(t.TempDir(),"published"))
    if len(published)!=1||published[0].Manifest.RecordCount!=2{
        t.Fatalf("group did not coalesce: %+v",published)
    }
    if store.ProcessingCursor().NextUSN!="300"{t.Fatal("group receipt failed to advance source")}
    if reclaimed,bytes,err:=store.ReclaimAcknowledged();
        reclaimed!=0||bytes!=0||!errors.Is(err,ErrRetentionNotAuthorized){
        t.Fatalf("group source was retired or mistaken for corruption: %d %d %v",reclaimed,bytes,err)
    }
    // Model an interruption after the durable group completion receipt,
    // before the processed cursor update reached stable storage.
    rewound:=store.ProcessingCursor()
    rewound.NextUSN=group[0].Batch.StartUSN
    if err:=atomicWrite(filepath.Join(dir,processedName),mustJSON(rewound));err!=nil{
        t.Fatal(err)
    }
    // FI sender may have legitimately transferred/retired the public
    // manifests. Group recovery may NOT require public spool files.
    for _,batch:=range published{
        if err:=os.Remove(batch.ManifestPath);err!=nil{t.Fatal(err)}
        if err:=os.Remove(batch.DataPath);err!=nil{t.Fatal(err)}
    }
    recovered,err:=Open(dir,DefaultMaxPendingBytes)
    if err!=nil{t.Fatalf("group cursor recovery depended on sender spool: %v",err)}
    if recovered.ProcessingCursor().NextUSN!="300"{
        t.Fatal("durable grouped completion was not recovered")
    }
    if _,ok,err:=recovered.Next();err!=nil||ok{
        t.Fatalf("fully accepted original source replayed: %t %v",ok,err)
    }
}

func TestTamperedGroupedReceiptCannotAdvanceCursor(t *testing.T){
    store,dir:=groupTestStore(t)
    for i:=uint64(100);i<300;i+=100{
        if err:=store.Append(exampleBatch(store.CaptureCursor(),i,i+100));err!=nil{t.Fatal(err)}
    }
    group,err:=store.PendingPublicationGroup(PublicationGroupLimits{
        MaxSegments:16,MaxRecords:4096,
    })
    if err!=nil{t.Fatal(err)}
    verifyAndCommitGroupedSourceInTest(t,store,group,filepath.Join(t.TempDir(),"published"))
    path:=groupedProcessingReceiptPath(dir,group[0])
    raw,err:=os.ReadFile(path)
    if err!=nil{t.Fatal(err)}
    altered:=strings.Replace(string(raw),group[1].SHA256,strings.Repeat("b",64),1)
    if altered==string(raw){t.Fatal("source identity was not present in durable receipt")}
    if err:=atomicWrite(path,[]byte(altered));err!=nil{t.Fatal(err)}
    rewound:=store.ProcessingCursor()
    rewound.NextUSN=group[0].Batch.StartUSN
    if err:=atomicWrite(filepath.Join(dir,processedName),mustJSON(rewound));err!=nil{t.Fatal(err)}
    if _,err:=Open(dir,DefaultMaxPendingBytes);!errors.Is(err,ErrCorrupt){
        t.Fatalf("tampered grouped source was accepted during restart: %v",err)
    }
}
