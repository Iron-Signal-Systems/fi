// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
    "bytes"
    "strings"
    "testing"
)
func TestRootBaselineConfigTransitionChangesOnlyOneGovernedRoot(t *testing.T){
    original:="version_id: 1.1\n"+
        "governed_root: G:\\FI-Test\n  baseline: false\n  baselineDate: never\n  baselineCompletion: never\n"+
        "governed_root: H:\\Other\n  baseline: false\n  baselineDate: never\n  baselineCompletion: never\n"+
        "collector.collection_every = 1m\ncollector.supporting_refresh_every = 30m\n"+
        "collector.usn_every = 10m\ncollector.windows_security_every = 1m\n"+
        "spool.target_batch_bytes = 33554432\nspool.max_record_bytes = 67108864\n"+
        "spool.max_batch_records = 262144\nstorage.spool_dir = C:\\FI\\spool\n"+
        "storage.stage_dir = C:\\FI\\stage\nstorage.state_dir = C:\\FI\\state\n"+
        "source.id = fs1.iss.local\nsender.poll_interval = 5s\n"+
        "sender.retry_backoff = 5s\nsender.generation_interval = 10m\n"+
        "sender.generation_max_encoded_bytes = 68719476736\n"+
        "sender.generation_transfer_timeout = 2h\n"+
        "receiver.address = 192.168.20.219:8443\n"+
        "receiver.name = fi-receiver.iss.local\nreceiver.timeout = 30s\n"
    hash:="sha256:"+strings.Repeat("a",64)
    candidate,err:=approvedRootBaselineConfigUpdate([]byte(original),
        "G:\\FI-Test","2026-11-29T10:35:00Z",hash)
    if err!=nil{t.Fatal(err)}
    if bytes.Count(candidate,[]byte("baseline: true"))!=1{
        t.Fatal("config falsely completed another root")
    }
    if !bytes.Contains(candidate,[]byte("governed_root: H:\\Other\n  baseline: false")){
        t.Fatal("unrelated governed root modified")
    }
    if _,err:=approvedRootBaselineConfigUpdate(candidate,"G:\\FI-Test",
        "2026-11-29T10:36:00Z",hash);err!=nil{
        // Explicit reevaluation must be a versioned later run, not a config
        // parser failure. The actual authorization is the explicit CLI.
        t.Fatal(err)
    }
}

func TestRootBaselineRejectsMissingCompletionFields(t *testing.T){
    original:="version_id: 1.1\n"+
        "governed_root: G:\\FI-Test\n"+
        "governed_root: H:\\Other\n"+
        "collector.collection_every = 1m\ncollector.supporting_refresh_every = 30m\n"+
        "collector.usn_every = 10m\ncollector.windows_security_every = 1m\n"+
        "spool.target_batch_bytes = 33554432\nspool.max_record_bytes = 67108864\n"+
        "spool.max_batch_records = 262144\nstorage.spool_dir = C:\\FI\\spool\n"+
        "storage.stage_dir = C:\\FI\\stage\nstorage.state_dir = C:\\FI\\state\n"+
        "source.id = fs1.iss.local\nsender.poll_interval = 5s\n"+
        "sender.retry_backoff = 5s\nsender.generation_interval = 10m\n"+
        "sender.generation_max_encoded_bytes = 68719476736\n"+
        "sender.generation_transfer_timeout = 2h\n"+
        "receiver.address = 192.168.20.219:8443\n"+
        "receiver.name = fi-receiver.iss.local\nreceiver.timeout = 30s\n"
    if _,err:=approvedRootBaselineConfigUpdate([]byte(original),"G:\\FI-Test",
        "2026-11-29T10:35:00Z","sha256:"+strings.Repeat("b",64));err==nil{
        t.Fatal("obsolete FI configuration without per-root baseline metadata was accepted")
    }
}
