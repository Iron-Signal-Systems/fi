// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package ficustody

import (
    "encoding/json"
    "crypto/sha256"
    "encoding/hex"
    "os"
    "strings"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

// A disposable FreeBSD native acceptance job checks out Windows at an EXACT
// pinned source SHA, runs this ACTUAL Go-type emitter, and checks the resulting
// receipt with the backend parser. Never clone fixture structures by hand.
func TestEmitActualWindowsCustodyExclusionReceiptForBackend(t *testing.T){
    destination:=os.Getenv("FI_WINDOWS_EXCLUSION_FIXTURE")
    if destination==""{return}
    original:=fixtureBatch(
        fixtureChange("20","10","101","256","32"),
        fixtureChange("40","1","102","256","32"),
        fixtureChange("21","10","103","2","32"),
    )
    scope,err:=usncapture.VolumeCaptureScopeID(original.VolumeIdentity)
    if err!=nil{t.Fatal(err)}
    original.ScopeID=scope
    prepared,err:=PrepareRead(original,Snapshot{
        Volume:original.VolumeIdentity,
        Root:fixtureIdentity("5"),
        Directories:[]DirectoryEdge{{
            Directory:fixtureIdentity("10"),Parent:fixtureIdentity("5"),
        }},
    },strings.Repeat("a",64))
    if err!=nil{t.Fatal(err)}
    if prepared.Receipt.Policy!=records.USNCustodyExclusionVerified||
        prepared.Receipt.ExcludedRecordCount!=2 ||
        prepared.Receipt.RetainedRecordCount!=1{
        t.Fatal("Windows fixture no longer represents exact intentional exclusion")
    }
    encoded,err:=json.Marshal(prepared.Receipt)
    if err!=nil{t.Fatal(err)}
    if err:=os.WriteFile(destination,encoded,0600);err!=nil{t.Fatal(err)}
}

// This fixture deliberately exercises the real classifier and receipt
// root-binding implementation without enabling the live emission gate.
func TestEmitActualWindowsMultiRootReceiptForBackend(t *testing.T){
 original:=fixtureBatch(
  fixtureChange("20","10","101","256","32"),
  fixtureChange("21","11","102","2","32"),
  fixtureChange("40","1","103","256","32"))
 scope,err:=usncapture.VolumeCaptureScopeID(original.VolumeIdentity);if err!=nil{t.Fatal(err)}
 original.ScopeID=scope
 state:=Snapshot{Volume:original.VolumeIdentity,Root:fixtureIdentity("5"),AdditionalRoots:[]records.NTFSObjectIdentity{fixtureIdentity("6")},
  Directories:[]DirectoryEdge{{fixtureIdentity("10"),fixtureIdentity("5")},{fixtureIdentity("11"),fixtureIdentity("6")}}}
 out,err:=Classify(original,state);if err!=nil{t.Fatal(err)}
 if len(out.Excluded)!=2||len(out.Retain)!=1{t.Fatal("fixture classification differs")}
 retained:=original;retained.Records=out.Retain
 hash:=func(x any)string{raw,err:=json.Marshal(x);if err!=nil{t.Fatal(err)};sum:=sha256.Sum256(raw);return hex.EncodeToString(sum[:])}
 receipt:=records.USNCustodyExclusionReceipt{
  ObservedAt:original.ObservedAt,CaptureScopeID:scope,JournalID:original.JournalID,VolumeIdentity:original.VolumeIdentity,
  StartUSN:original.StartUSN,NextUSN:original.NextUSN,OriginalReadSHA256:hash(original),RetainedBatchSHA256:hash(retained),ExcludedRecordsSHA256:hash(out.Excluded),
  OriginalRecordCount:len(original.Records),RetainedRecordCount:len(out.Retain),ExcludedRecordCount:len(out.Excluded),
  NativeWitnessSHA256:strings.Repeat("a",64),BeforeStateSHA256:hash(state),AfterStateSHA256:hash(out.Next),
 }
 if err:=bindVerifiedRootInventory(&receipt,state);err!=nil{t.Fatal(err)}
 if err:=records.ValidateUSNCustodyExclusionReceipt(receipt);err!=nil{t.Fatal(err)}
 if receipt.Policy!=records.USNCustodyExclusionMultiRoot||receipt.SenderPoolRootIdentity==nil||*receipt.SenderPoolRootIdentity!=state.AdditionalRoots[0]{t.Fatal("pool identity omitted")}
 if destination:=os.Getenv("FI_WINDOWS_MULTIROOT_EXCLUSION_FIXTURE");destination!=""{
  raw,err:=json.Marshal(receipt);if err!=nil{t.Fatal(err)}
  if err:=os.WriteFile(destination,raw,0600);err!=nil{t.Fatal(err)}
 }
}
