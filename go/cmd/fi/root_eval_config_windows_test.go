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

func TestRootBaselineLegacyConfigAddsMissingFieldsWithoutTouchingOtherRoots(t *testing.T){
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
    completion:="sha256:"+strings.Repeat("b",64)
    after,err:=approvedRootBaselineConfigUpdate([]byte(original),
      "G:\\FI-Test","2026-11-29T10:35:00Z",completion)
    if err!=nil{t.Fatalf("legacy config was not migrated: %v",err)}
    expected:="governed_root: G:\\FI-Test\n"+
      "  baseline: true\n  baselineDate: 2026-11-29T10:35:00Z\n"+
      "  baselineCompletion: "+completion+"\n"+
      "governed_root: H:\\Other\n"
    if !bytes.Contains(after,[]byte(expected)){t.Fatalf("wrong root metadata: %s",after)}
    if !bytes.Contains(after,[]byte("governed_root: H:\\Other\ncollector.collection_every")){
      t.Fatal("another governed root or operational settings were modified")
    }
}
func TestRootBaselineUpdateKeepsCRLFAndComments(t *testing.T){
    original:="version_id: 1.1\r\n"+
        "governed_root: G:\\FI-Test\r\n"+
        "  # root-specific note\r\n"+
        "  baseline: false\r\n  baselineDate: never\r\n  baselineCompletion: never\r\n"+
        "governed_root: H:\\Other\r\n"+
        "collector.collection_every = 1m\r\ncollector.supporting_refresh_every = 30m\r\n"+
        "collector.usn_every = 10m\r\ncollector.windows_security_every = 1m\r\n"+
        "spool.target_batch_bytes = 33554432\r\nspool.max_record_bytes = 67108864\r\n"+
        "spool.max_batch_records = 262144\r\nstorage.spool_dir = C:\\FI\\spool\r\n"+
        "storage.stage_dir = C:\\FI\\stage\r\nstorage.state_dir = C:\\FI\\state\r\n"+
        "source.id = fs1.iss.local\r\nsender.poll_interval = 5s\r\n"+
        "sender.retry_backoff = 5s\r\nsender.generation_interval = 10m\r\n"+
        "sender.generation_max_encoded_bytes = 68719476736\r\n"+
        "sender.generation_transfer_timeout = 2h\r\n"+
        "receiver.address = 192.168.20.219:8443\r\n"+
        "receiver.name = fi-receiver.iss.local\r\nreceiver.timeout = 30s\r\n"
    result,err:=approvedRootBaselineConfigUpdate([]byte(original),
        "G:\\FI-Test","2026-11-29T10:35:00Z","sha256:"+strings.Repeat("c",64))
    if err!=nil{t.Fatal(err)}
    if !bytes.Contains(result,[]byte("  # root-specific note\r\n")){t.Fatal("root comments lost")}
    if bytes.Contains(bytes.ReplaceAll(result,[]byte("\r\n"),nil),[]byte("\n")){
        t.Fatal("config update introduced mixed newlines")
    }
}
