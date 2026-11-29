// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package ficustody

import(
  "strings"
  "testing"

  "github.com/Iron-Signal-Systems/fi/go/internal/records"
  "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

func TestExclusionReceiptBindsOriginalAndRetainedWithoutCursorMutation(t *testing.T){
  root:=fixtureIdentity("5")
  source:=fixtureBatch(
    fixtureChange("20","10","101","256","32"),
    fixtureChange("40","1","102","256","32"),
    fixtureChange("21","10","103","2","32"))
  var err error
  source.ScopeID,err=usncapture.VolumeCaptureScopeID(source.VolumeIdentity)
  if err!=nil{t.Fatal(err)}
  initial:=Snapshot{Volume:fixtureVolume(),Root:root,
    Directories:[]DirectoryEdge{{fixtureIdentity("10"),root}}}
  prepared,err:=PrepareRead(source,initial,strings.Repeat("a",64))
  if err!=nil{t.Fatal(err)}
  got:=prepared.Receipt
  if got.Policy!=records.USNCustodyExclusionVerified||
    got.OriginalRecordCount!=3||got.ExcludedRecordCount!=2||
    got.RetainedRecordCount!=1||len(prepared.Retained.Records)!=1||
    prepared.Retained.Records[0].FileIdentity!=fixtureIdentity("40"){
    t.Fatalf("excluded original record accounting is wrong: %+v",got)
  }
  if err:=records.ValidateUSNCustodyExclusionReceipt(got);err!=nil{t.Fatal(err)}
  got.ExcludedRecordCount++
  if err:=records.ValidateUSNCustodyExclusionReceipt(got);err==nil{
    t.Fatal("tampered exclusion arithmetic accepted")
  }
  if len(source.Records)!=3||len(initial.Directories)!=1{
    t.Fatal("proof preparation mutated source batch or durable classifier")
  }
}
func TestExcludedOnlyReadCannotPretendSourceIdle(t *testing.T){
  root:=fixtureIdentity("5")
  source:=fixtureBatch(fixtureChange("20","10","101","256","32"))
  source.ScopeID,_=usncapture.VolumeCaptureScopeID(source.VolumeIdentity)
  prepared,err:=PrepareRead(source,Snapshot{Volume:fixtureVolume(),Root:root,
    Directories:[]DirectoryEdge{{fixtureIdentity("10"),root}}},
    strings.Repeat("a",64))
  if err!=nil{t.Fatal(err)}
  if len(prepared.Retained.Records)!=0||
    prepared.Receipt.ExcludedRecordCount!=1||
    prepared.Receipt.StartUSN==prepared.Receipt.NextUSN{
    t.Fatalf("excluded-only interval vanished: %+v",prepared.Receipt)
  }
  _,err=PrepareRead(source,Snapshot{Volume:fixtureVolume(),Root:root,
    Directories:[]DirectoryEdge{{fixtureIdentity("10"),root}}},"")
  if err==nil{t.Fatal("missing native custody witness accepted")}
}
func TestNoExclusionReceiptDoesNotClaimNativeExclusionAuthority(t *testing.T){
  source:=fixtureBatch(fixtureChange("40","1","102","256","32"))
  source.ScopeID,_=usncapture.VolumeCaptureScopeID(source.VolumeIdentity)
  prepared,err:=PrepareRead(source,Snapshot{Volume:fixtureVolume(),
    Root:fixtureIdentity("5")}, "")
  if err!=nil{t.Fatal(err)}
  if prepared.Receipt.Policy!=records.USNCustodyExclusionNone||
    prepared.Receipt.ExcludedRecordCount!=0||
    prepared.Receipt.CustodyRootIdentity!=nil{
    t.Fatalf("unexpected hidden exclusion in None policy: %+v",prepared.Receipt)
  }
}
