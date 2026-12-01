// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package spool

import (
    "errors"
    "os"
    "path/filepath"
    "strings"
    "testing"
)

func TestDeferredGroupCrashBetweenTwoPublicManifestsDoesNotCommit(t *testing.T){
    dir:=filepath.Join(t.TempDir(),"spool")
    if err:=os.Mkdir(dir,0700);err!=nil{t.Fatal(err)}
    writer,err:=NewDeferredWriter(dir,DefaultBatchSize,CollectorIdentity{
        ExecutablePath:"collector-test",
        ExecutableSHA256:strings.Repeat("a",64),
    })
    if err!=nil{t.Fatal(err)}
    writer.batchSize=1 // force three distinct signed transport manifests
    for i:=0;i<3;i++{
        if err:=writer.Append("USNVolumeHeader","volume",map[string]int{"interval":i});err!=nil{
            t.Fatal(err)
        }
    }
    if err:=writer.Close();err!=nil{t.Fatal(err)}
    if len(writer.FinalizedBatches())!=3{t.Fatal("test did not create multiple transport batches")}
    writer.deferredPublishTestHook=func(i int)error{
        if i==0{return errors.New("SIMULATED PROCESS LOSS after first published manifest")}
        return nil
    }
    committed:=false
    _,err=writer.PublishDeferredVerified(
        func(b []FinalizedBatch)error{
            if len(b)!=3{return errors.New("incomplete private group")}
            return nil
        },
        func([]FinalizedBatch,PublishedGroupProof)error{
            committed=true
            return nil
        },
    )
    if err==nil||committed{
        t.Fatalf("partial public manifest incorrectly completed group: %v",err)
    }
    entries,err:=os.ReadDir(dir)
    if err!=nil{t.Fatal(err)}
    if len(entries)!=2{
        t.Fatalf("partial group published %d objects, want one data/manifest pair",len(entries))
    }
    if info,err:=os.Lstat(writer.workDir);err!=nil||!info.IsDir(){
        t.Fatalf("interrupted USN group private evidence was incorrectly retired: %v",err)
    }
    // A retry must fail closed rather than overwrite an already published
    // batch or invent an Accepted group completion receipt.
    writer.deferredPublishTestHook=nil
    if _,err:=writer.PublishDeferredVerified(
        func([]FinalizedBatch)error{return nil},
        func([]FinalizedBatch,PublishedGroupProof)error{
            t.Fatal("ambiguous group unexpectedly committed on retry")
            return nil
        },
    );err==nil{
        t.Fatal("partial published transport group was blindly replayed")
    }
}
