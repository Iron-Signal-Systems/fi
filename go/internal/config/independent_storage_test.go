// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package config

import (
    "strings"
    "testing"
)

func independentStorageFixture()string{
    source:=validSingleCustodySourceConfiguration()
    source=strings.Replace(source,`custody\spool`,`custody\collector\spool`,1)
    source=strings.Replace(source,`custody\state`,`custody\collector\state`,1)
    source=strings.Replace(source,`custody\volumes`,`custody\usn\capture`,1)
    source=strings.Replace(source,`custody\stage`,`custody\sender\stage`,1)
    return source+"\nstorage.layout = independent-v1\n"+
        "storage.server_writer_sid = S-1-5-21-111-222-333-1001\n"+
        "storage.governed_writer_sid = S-1-5-21-111-222-333-1002\n"+
        "storage.usn_writer_sid = S-1-5-21-111-222-333-1003\n"+
        "storage.sender_writer_sid = S-1-5-21-111-222-333-1004\n"
}

func TestIndependentStorageConfigurationExact(t *testing.T){
    raw:=independentStorageFixture()
    cfg,err:=Parse(strings.NewReader(raw))
    if err!=nil{t.Fatal(err)}
    if cfg.Storage.Layout!=IndependentStorageLayout||cfg.Storage.IndependentWriters.Sender!="S-1-5-21-111-222-333-1004"{t.Fatal("independent identity authority omitted")}
    for name,change:=range map[string]string{
        "shared-account":strings.Replace(raw,"333-1004","333-1001",1),
        "noncanonical":strings.Replace(raw,"333-1004","333-01004",1),
        "local-system":strings.Replace(raw,"S-1-5-21-111-222-333-1004","S-1-5-18",1),
        "no-layout":strings.Replace(raw,"storage.layout = independent-v1","",1),
        "peer-spool":strings.Replace(raw,`custody\collector\spool`,`custody\governed-collector\spool`,1),
        "legacy-capture":strings.Replace(raw,`custody\usn\capture`,`custody\volumes`,1),
        "unknown-layout":strings.Replace(raw,"independent-v1","independent-v2",1),
        "missing-sender":strings.Replace(raw,"storage.sender_writer_sid = S-1-5-21-111-222-333-1004","",1),
    }{
        t.Run(name,func(t *testing.T){if _,err:=Parse(strings.NewReader(change));err==nil{t.Fatal("unsafe independent config accepted")}})
    }
}
