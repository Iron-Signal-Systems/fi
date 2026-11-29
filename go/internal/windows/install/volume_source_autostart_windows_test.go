// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package install

import (
    "testing"
    "golang.org/x/sys/windows/svc/mgr"
)

func TestVolumeSourceServicesRemainAutomaticAtInstall(t *testing.T) {
    // The third parameter previously demoted collector and sender to Manual
    // simply because the original baseline was not yet complete.
    contracts:=approval2Server2016ServiceContracts(DesiredFIIdentities{},false,true)
    for _,name:=range []string{"FICollector","FISender"} {
        found:=false
        for _,contract:=range contracts{
            if contract.Name!=name{continue}
            found=true
            if contract.StartType!=uint32(mgr.StartAutomatic){
                t.Fatalf("%s start=%d, want Automatic",name,contract.StartType)
            }
        }
        if !found{t.Fatalf("missing service %s",name)}
    }
}
