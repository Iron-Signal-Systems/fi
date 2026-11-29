// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package ficustody

import (
    "encoding/json"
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
