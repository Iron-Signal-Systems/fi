// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package config

import(
    "strings"
    "testing"
)

func validSingleCustodySourceConfiguration()string{
    source:=validVersion11OperationalConfiguration()
    source=strings.Replace(source,
        "governed_root: D:\\Shares\\Finance",
        "governed_root: G:\\FI-Test\n  baseline: false\n  baselineDate: never\n  baselineCompletion: never",1)
    source=strings.Replace(source,
        "collector.usn_every = 10m",
        "collector.usn_every = 10m\ncollector.usn_mode = volume-source-v1\n"+
        "collector.usn_capture_max_bytes = 17179869184\n"+
        "collector.usn_capture_min_free_bytes = 2147483648\n"+
        "collector.usn_capture_every = 100ms\n"+
        "collector.usn_processing_every = 100ms\n"+
        "collector.usn_observation_every = 2s\n"+
        "collector.usn_observation_max_objects_per_segment = 2048",1)
    source=strings.Replace(source,
        "storage.spool_dir = D:\\FI\\spool",
        "storage.spool_dir = C:\\ProgramData\\FI\\custody\\spool",1)
    source=strings.Replace(source,
        "storage.stage_dir = C:\\ProgramData\\FI\\transport-v2-drain\\stage",
        "storage.stage_dir = C:\\ProgramData\\FI\\custody\\stage",1)
    source=strings.Replace(source,
        "storage.state_dir = C:\\ProgramData\\FI\\state",
        "storage.state_dir = C:\\ProgramData\\FI\\custody\\state\n"+
        "storage.usn_capture_dir = C:\\ProgramData\\FI\\custody\\volumes\n"+
        "storage.custody_root = C:\\ProgramData\\FI\\custody",1)
    return source
}
func TestSingleServerCustodyConfiguredWithoutExtraDisk(t *testing.T){
    source:=validSingleCustodySourceConfiguration()
    value,err:=Parse(strings.NewReader(source))
    if err!=nil{t.Fatal(err)}
    if value.Storage.CustodyRoot!="C:\\ProgramData\\FI\\custody" ||
        value.Storage.USNCaptureDir!="C:\\ProgramData\\FI\\custody\\volumes"{
        t.Fatalf("config ignored server-level custody: %+v",value.Storage)
    }
    for name,bad:=range map[string]string{
        "split-spool":strings.Replace(source,
            "storage.spool_dir = C:\\ProgramData\\FI\\custody\\spool",
            "storage.spool_dir = G:\\FI-Test\\spool",1),
        "capture-below-stage":strings.Replace(source,
            "storage.usn_capture_dir = C:\\ProgramData\\FI\\custody\\volumes",
            "storage.usn_capture_dir = C:\\ProgramData\\FI\\custody\\stage\\usn",1),
        "unsafe-root":strings.Replace(source,
            "storage.custody_root = C:\\ProgramData\\FI\\custody",
            "storage.custody_root = C:\\ProgramData\\FI\\..\\custody",1),
        "unreviewed-legacy-mode":strings.Replace(source,
            "collector.usn_mode = volume-source-v1\n","",1),
        "split-state":strings.Replace(source,
            "storage.state_dir = C:\\ProgramData\\FI\\custody\\state",
            "storage.state_dir = G:\\FI-Test\\state",1),
    }{
        t.Run(name,func(t *testing.T){
            if _,err:=Parse(strings.NewReader(bad));err==nil{
                t.Fatal("unsafe single-root storage layout accepted")
            }
        })
    }
}
