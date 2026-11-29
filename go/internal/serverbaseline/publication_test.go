// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package serverbaseline

import(
 "context"
 "errors"
 "os"
 "path/filepath"
 "reflect"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/rooteval"
 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func sealedPublicationFixture(t *testing.T)(string,Attempt){
 t.Helper()
 state:=t.TempDir()
 source:=testSource(t,filepath.Join(t.TempDir(),"NTFS-volume"))
 attempt,_,err:=OpenInitial(state,source)
 if err!=nil{t.Fatal(err)}
 dir,err:=RunDir(state,attempt)
 if err!=nil{t.Fatal(err)}
 j,err:=rooteval.Open(dir,source.Root,attempt.RunID,attempt.StartedUTC)
 if err!=nil{t.Fatal(err)}
 finishOne(t,j,rooteval.Counters{Entries:1,FileObservations:1})
 if _,err:=Seal(state,attempt,j);err!=nil{t.Fatal(err)}
 if err:=j.Close();err!=nil{t.Fatal(err)}
 return state,attempt
}
func testPublisher()spool.CollectorIdentity{
 return spool.CollectorIdentity{ExecutablePath:"FI-Server-Baseline-Signed-Test",
  ExecutableSHA256:strings.Repeat("a",64)}
}
func TestServerReceiptIsSignedAndNeverAutomaticallyRepublished(t *testing.T){
 state,attempt:=sealedPublicationFixture(t)
 dir:=filepath.Join(t.TempDir(),"spool")
 proof,err:=PublishSealedReceipt(context.Background(),state,attempt,dir,testPublisher())
 if err!=nil{t.Fatal(err)}
 if proof.Status!="LocallyPublishedAwaitingSoR"||proof.ManifestPath==""||
    len(proof.ReceiptSHA256)!=71{
  t.Fatalf("local receipt falsely claimed backend acceptance or lacks immutable proof: %+v",proof)
 }
 verified,err:=spool.VerifyManifest(proof.ManifestPath)
 if err!=nil||!verified.Verified||verified.Manifest.RecordCount!=1{
  t.Fatalf("signed source receipt manifest not fully verified: %v",err)
 }
 entries,err:=os.ReadDir(dir)
 if err!=nil{t.Fatal(err)}
 again,err:=PublishSealedReceipt(context.Background(),state,attempt,dir,testPublisher())
 if err!=nil||!reflect.DeepEqual(again,proof){
  t.Fatalf("second baseline run changed sender receipt: %+v %+v %v",proof,again,err)
 }
 after,err:=os.ReadDir(dir)
 if err!=nil||len(entries)!=len(after){
  t.Fatal("initial verified server receipt was silently duplicated")
 }
}
func TestUncertainServerReceiptIntentNeverResendsAfterCrash(t *testing.T){
 state,attempt:=sealedPublicationFixture(t)
 dir,err:=SourceStateDir(state,attempt.Source)
 if err!=nil{t.Fatal(err)}
 digest,err:=ReceiptSHA256(state,attempt)
 if err!=nil{t.Fatal(err)}
 intent:=publicationIntent{Version:PublicationVersion,RunID:attempt.RunID,
  ReceiptSHA256:digest}
 if err:=saveNewJSON(filepath.Join(dir,"publication-"+attempt.RunID+".intent.json"),intent);err!=nil{
  t.Fatal(err)
 }
 spoolDir:=filepath.Join(t.TempDir(),"spool")
 if _,err:=PublishSealedReceipt(context.Background(),state,attempt,spoolDir,testPublisher());
    !errors.Is(err,ErrPublicationUncertain){
  t.Fatalf("ambiguous local spool receipt was silently republished: %v",err)
 }
 if _,err:=os.Stat(spoolDir);!errors.Is(err,os.ErrNotExist){
  t.Fatal("ambiguous publication created a second spool writer")
 }
}
