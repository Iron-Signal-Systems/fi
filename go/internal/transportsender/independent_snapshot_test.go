// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import (
 "context"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func TestIndependentSnapshotNeverMutatesProducerAndRejectsCorruption(t *testing.T){
 root:=t.TempDir()
 source:=filepath.Join(root,"collector","spool")
 w,err:=spool.NewWriter(source,10,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
 if err!=nil{t.Fatal(err)}
 if err:=w.Append("Fixture","scope",map[string]int{"i":1});err!=nil{t.Fatal(err)}
 if err:=w.Close();err!=nil{t.Fatal(err)}
 b:=w.FinalizedBatches()[0]
 private:=filepath.Join(root,"sender","private")
 if err:=os.MkdirAll(private,0700);err!=nil{t.Fatal(err)}
 proof,err:=SnapshotIndependentPublishedBatch(context.Background(),b.ManifestPath,private)
 if err!=nil{t.Fatal(err)}
 if proof.BatchID!=b.Manifest.BatchID||proof.DataSHA256!=b.Manifest.DataSHA256||proof.ManifestSHA256!=b.ManifestSHA256||proof.RecordCount!=1{t.Fatalf("incorrect proof %+v",proof)}
 if v,err:=spool.VerifyManifest(b.ManifestPath);err!=nil||!v.Verified{t.Fatalf("producer custody changed: %v",err)}
 if _,err:=SnapshotIndependentPublishedBatch(context.Background(),b.ManifestPath,private);err==nil{t.Fatal("overwrote existing sender claim")}
 if _,err:=SnapshotIndependentPublishedBatch(context.Background(),b.ManifestPath,source);err==nil{t.Fatal("accepted producer directory")}
 bad:=filepath.Join(root,"sender","bad")
 if err:=os.MkdirAll(bad,0700);err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(b.DataPath,[]byte("corrupt\n"),0600);err!=nil{t.Fatal(err)}
 if _,err:=SnapshotIndependentPublishedBatch(context.Background(),b.ManifestPath,bad);err==nil{t.Fatal("corrupt producer snapshot accepted")}
 if _,err:=os.Stat(filepath.Join(bad,filepath.Base(b.ManifestPath)));!os.IsNotExist(err){t.Fatal("corrupt snapshot exposed manifest")}
}
