// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import(
 "encoding/json"
 "os"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

func archiveReceiptFixture(t *testing.T)ObservationArchiveReceipt{
 t.Helper()
 volume:=records.VolumeIdentity{MethodVersion:"windows-file-id-info-ntfs/0.1",VolumeGUID:`\\?\Volume{12345678-1234-1234-1234-123456789abc}\`,VolumeSerial:"123456789"}
 scope,err:=usncapture.VolumeCaptureScopeID(volume)
 if err!=nil{t.Fatal(err)}
 before:=usncapture.Cursor{Version:usncapture.SchemaVersion,ScopeID:scope,JournalID:"1",VolumeIdentity:volume,NextUSN:"10"}
 after:=before;after.NextUSN="20"
 key,err:=usncapture.ObservationArchiveKey(before)
 if err!=nil{t.Fatal(err)}
 v:=verifiedObservationArchive{Key:key,Witness:usncapture.ObservationArchiveWitness{Version:"fi-usn-observation-archive/1",Before:before,After:after,SourceReceiptSHA256:strings.Repeat("b",64),SHA256:strings.Repeat("c",64),Bytes:100},Native:ficustody.IndependentObjectWitness{FinalPath:volume.VolumeGUID+`pool\.fi-spillover\g-usn\.fi-archive\.fi-route-`+key+".payload",FileIndex:1}}
 r,err:=newArchiveReceipt(v,usncapture.BoundedSourceSeed{WitnessSHA256:strings.Repeat("a",64)})
 if err!=nil{t.Fatal(err)}
 return r
}

func TestArchiveReceiptCanonicalAndSourceBinding(t *testing.T){
 r:=archiveReceiptFixture(t)
 dir:=t.TempDir()
 raw,err:=json.Marshal(r);if err!=nil{t.Fatal(err)}
 path:=archiveReceiptPath(dir,r.Key)
 if err:=os.WriteFile(path,raw,0600);err!=nil{t.Fatal(err)}
 got,err:=readArchiveReceipt(dir,r.Archive.Before,r.SourceSeedSHA256)
 if err!=nil||got!=r{t.Fatal(got,err)}
 if _,err:=readArchiveReceipt(dir,r.Archive.Before,strings.Repeat("d",64));err==nil{t.Fatal("wrong source seed admitted")}
 if err:=os.WriteFile(path,append(raw,' '),0600);err!=nil{t.Fatal(err)}
 if _,err:=readArchiveReceipt(dir,r.Archive.Before,r.SourceSeedSHA256);err==nil{t.Fatal("noncanonical receipt admitted")}
 if err:=os.WriteFile(path,raw,0600);err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(path+".open",[]byte("interrupted"),0600);err!=nil{t.Fatal(err)}
 if _,err:=readArchiveReceipt(dir,r.Archive.Before,r.SourceSeedSHA256);err==nil{t.Fatal("interrupted receipt admitted")}
}
func TestArchiveReceiptRejectsChangedNativeIdentityAndInterval(t *testing.T){
 r:=archiveReceiptFixture(t)
 for _,change:=range []func(*ObservationArchiveReceipt){
  func(v *ObservationArchiveReceipt){v.Native.FileIndex++},
  func(v *ObservationArchiveReceipt){v.Archive.After.NextUSN="21"},
  func(v *ObservationArchiveReceipt){v.Archive.SHA256=strings.Repeat("d",64)},
 }{
  bad:=r;change(&bad)
  if err:=validateArchiveReceipt(bad,r.Archive.Before,r.SourceSeedSHA256);err==nil{t.Fatal("changed receipt admitted")}
 }
 bad:=r;bad.Archive.After.NextUSN="9";bad.SHA256,_=archiveReceiptDigest(bad)
 if err:=validateArchiveReceipt(bad,r.Archive.Before,r.SourceSeedSHA256);err==nil{t.Fatal("regressed interval admitted")}
}


func TestArchiveLookupNeverFallsBackOnProvisionalOrCorruptReceipt(t *testing.T){
 r:=archiveReceiptFixture(t)
 dir:=t.TempDir()
 path:=archiveReceiptPath(dir,r.Key)
 if _,exists,err:=lookupArchiveReceipt(dir,r.Archive.Before,r.SourceSeedSHA256);exists||err!=nil{t.Fatal("clean absence",exists,err)}
 if err:=os.WriteFile(path+".open",[]byte("unfinished"),0600);err!=nil{t.Fatal(err)}
 if _,exists,err:=lookupArchiveReceipt(dir,r.Archive.Before,r.SourceSeedSHA256);exists||err==nil{t.Fatal("provisional treated as clean absence",exists,err)}
 if err:=os.Remove(path+".open");err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(path,[]byte("broken"),0600);err!=nil{t.Fatal(err)}
 if _,exists,err:=lookupArchiveReceipt(dir,r.Archive.Before,r.SourceSeedSHA256);exists||err==nil{t.Fatal("corrupt receipt treated as clean absence",exists,err)}
 raw,err:=json.Marshal(r);if err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(path,raw,0600);err!=nil{t.Fatal(err)}
 got,exists,err:=lookupArchiveReceipt(dir,r.Archive.Before,r.SourceSeedSHA256)
 if err!=nil||!exists||got!=r{t.Fatal(got,exists,err)}
}


func TestArchiveReceiptRejectsProducerOwnedCandidateEvenWithValidDigest(t *testing.T){
 r:=archiveReceiptFixture(t)
 r.Native.FinalPath=strings.Replace(r.Native.FinalPath,`\.fi-archive\`,`\`,1)
 var err error
 r.SHA256,err=archiveReceiptDigest(r)
 if err!=nil{t.Fatal(err)}
 if err:=validateArchiveReceipt(r,r.Archive.Before,r.SourceSeedSHA256);err==nil{t.Fatal("producer-owned candidate admitted as retained custody")}
}
