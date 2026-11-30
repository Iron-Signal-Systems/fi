// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import (
    "strings"
    "testing"
)

func TestFIv1NativeCustodyPlannerRefusesLegacyStateDirectoryFallback(t *testing.T){
    base:=ConfigState{
        USNMode:"volume-source-v1",
        CustodyRoot:`C:\ProgramData\FI\custody`,
        SpoolDir:`C:\ProgramData\FI\custody\spool`,
        StageDir:`C:\ProgramData\FI\custody\stage`,
        USNCaptureDir:`C:\ProgramData\FI\custody\volumes`,
    }
    if err:=applyFIStorageDefaults(&base);err==nil {
        t.Fatal("FI native source silently accepted missing state_dir")
    }
    if base.StateDir!= "" {t.Fatalf("FI v1 synthesized unapproved legacy state: %q",base.StateDir)}
    base.StateDir=`C:\ProgramData\FI\custody\state`
    if err:=applyFIStorageDefaults(&base);err!=nil{t.Fatal(err)}
    if base.StateDir!=`C:\ProgramData\FI\custody\state`{
        t.Fatal("FI rewrote approved native state path")
    }
}

func TestFIv1NativeSourceRequiresEveryCustodyPathExplicit(t *testing.T){
    complete:=ConfigState{
        USNMode:"volume-source-v1",
        CustodyRoot:`C:\ProgramData\FI\custody`,
        StateDir:`C:\ProgramData\FI\custody\state`,
        SpoolDir:`C:\ProgramData\FI\custody\spool`,
        StageDir:`C:\ProgramData\FI\custody\stage`,
        USNCaptureDir:`C:\ProgramData\FI\custody\volumes`,
    }
    for _,item:=range []struct{label string;clear func(*ConfigState)}{
        {"custody root",func(v *ConfigState){v.CustodyRoot=""}},
        {"state",func(v *ConfigState){v.StateDir=""}},
        {"spool",func(v *ConfigState){v.SpoolDir=""}},
        {"stage",func(v *ConfigState){v.StageDir=""}},
        {"USN queue",func(v *ConfigState){v.USNCaptureDir=""}},
    }{
        t.Run(item.label,func(t *testing.T){
            candidate:=complete
            item.clear(&candidate)
            if err:=applyFIStorageDefaults(&candidate);err==nil||
                !strings.Contains(err.Error(),"no legacy fallback"){
                t.Fatalf("FI accepted omitted native storage path: %v",err)
            }
        })
    }
}
