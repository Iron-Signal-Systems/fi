// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package install

import (
    "path/filepath"
    "testing"

    "golang.org/x/sys/windows/svc/mgr"
)

func TestSourceModeInstallerStagesCollectorAndSenderWithSeparateReaderService(t *testing.T){
    identities:=DesiredFIIdentities{}
    contracts:=approval2Server2016ServiceContracts(identities,false,true)
    contract:=func(name string)approval2ServiceContract{
        for _,c:=range contracts{
            if c.Name==name{return c}
        }
        t.Fatalf("missing FI service %s",name)
        return approval2ServiceContract{}
    }
    for _,name:=range []string{"FICollector","FISender"}{
        if contract(name).StartType!=mgr.StartAutomatic{
            t.Fatalf("%s must auto-start independently of root inventory",name)
        }
    }
    for _,name:=range []string{"FIUSNReader","FIObjReader"}{
        if contract(name).StartType!=mgr.StartAutomatic{
            t.Fatalf("separate %s helper not available for governed bootstrap",name)
        }
    }
    legacy:=approval2Server2016ServiceContracts(identities,false)
    for _,c:=range legacy{
        if (c.Name=="FICollector"||c.Name=="FISender") &&
            c.StartType!=mgr.StartAutomatic{
            t.Fatalf("opt-in mode changed accepted legacy install %s",c.Name)
        }
    }
}
func TestFirstReleaseInstallerOwnsNativeProtectedCustodyRoot(t *testing.T) {
	root := t.TempDir()
    custody:=filepath.Join(root,"custody")
	sourceRoot := filepath.Join(custody, "volumes")
	value := ConfigState{
		Path:          filepath.Join(root, "config", "fi.conf"),
        CustodyRoot: custody,
		SpoolDir:      filepath.Join(custody, "spool"),
		StageDir:      filepath.Join(custody, "stage"),
		StateDir:      filepath.Join(custody, "state"),
		USNMode:       "volume-source-v1",
		USNCaptureDir: sourceRoot,
	}
	directories, err := approval2OperationalDirectoryPaths(value, approval1PKIHandoff{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, dir := range directories {
		if filepath.Clean(dir) == filepath.Clean(sourceRoot) {
			found = true
		}
	}
	if !found {
		t.Fatal("installer did not prepare protected original NTFS source queue root")
	}
    custodyFound:=false
    for _,dir:=range directories{
        if filepath.Clean(dir)==filepath.Clean(custody){custodyFound=true}
    }
    if !custodyFound{
        t.Fatal("installer omitted original protected FI v1 custody root")
    }
	value.USNMode = ""
	directories, err = approval2OperationalDirectoryPaths(value, approval1PKIHandoff{})
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range directories {
		if filepath.Clean(dir) == filepath.Clean(sourceRoot) {
			t.Fatal("legacy installer mutated source-mode custody path")
		}
	}
}
