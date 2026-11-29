// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

// A read-only Windows source-discovery diagnostic. This is NOT a new USN
// reader, source anchor writer, server-wide baseline, or installation command.
package main

import (
    "context"
    "encoding/json"
    "fmt"
    "os"

    "github.com/Iron-Signal-Systems/fi/go/internal/volumecoverage"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/volumeinventory"
)

func main(){
    if len(os.Args)!=1{
        fmt.Fprintln(os.Stderr,"usage: fi-volume-inventory.exe (read-only)")
        os.Exit(2)
    }
    inventory,err:=volumeinventory.Discover(context.Background())
    if err!=nil{
        fmt.Fprintln(os.Stderr,"FI source inventory failed closed:",err)
        os.Exit(1)
    }
    plan,err:=volumecoverage.Build(inventory)
    if err!=nil{
        fmt.Fprintln(os.Stderr,"FI source plan rejected:",err)
        os.Exit(1)
    }
    status:="SourceCandidatesDiscovered"
    if len(plan.Gaps)!=0{status="InventoryWithExplicitCoverageGaps"}
    report:=struct{
        Version string `json:"version"`
        Status string `json:"status"`
        ReadOnly bool `json:"read_only"`
        LiveUSNUnchanged bool `json:"live_usn_unchanged"`
        Sources []volumecoverage.Source `json:"sources"`
        Gaps []volumecoverage.Gap `json:"gaps"`
    }{
        Version:"fi-server-volume-discovery/1",
        Status:status,ReadOnly:true,LiveUSNUnchanged:true,
        Sources:plan.Sources,Gaps:plan.Gaps,
    }
    encoder:=json.NewEncoder(os.Stdout)
    encoder.SetIndent("","  ")
    if err:=encoder.Encode(report);err!=nil{
        fmt.Fprintln(os.Stderr,"FI inventory report could not be emitted:",err)
        os.Exit(1)
    }
}
