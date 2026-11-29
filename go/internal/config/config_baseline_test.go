// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package config

import (
    "strings"
    "testing"
)

func TestPerRootBaselineStatusAndDate(t *testing.T) {
    raw:=`version_id: 1.1
governed_root: G:\FI-Test
  baseline: true
  baselineDate: 2026-11-12T12:12:23Z
  baselineCompletion: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
governed_root: H:\Records
  baseline: false
  baselineDate: never
  baselineCompletion: never
`
    // Focus parsing of new per-root status fields without weakening the
    // strict operational version 1.1 contract. The other required values
    // are supplied by the normal test fixture.
    raw+=`
collector.collection_every = 1m
collector.supporting_refresh_every = 30m
collector.usn_every = 10m
collector.windows_security_every = 1m
spool.target_batch_bytes = 33554432
spool.max_record_bytes = 67108864
spool.max_batch_records = 262144
storage.spool_dir = C:\FI\spool
storage.stage_dir = C:\FI\stage
storage.state_dir = C:\FI\state
source.id = fs1.iss.local
sender.poll_interval = 5s
sender.retry_backoff = 5s
sender.generation_interval = 10m
sender.generation_max_encoded_bytes = 68719476736
sender.generation_transfer_timeout = 2h
receiver.address = 192.168.20.219:8443
receiver.name = fi-receiver.iss.local
receiver.timeout = 30s
`
    cfg,err:=Parse(strings.NewReader(raw))
    if err!=nil{t.Fatal(err)}
    if len(cfg.RootBaselines)!=2 ||
        !cfg.RootBaselines[0].Baseline ||
        cfg.RootBaselines[0].BaselineDate!="2026-11-12T12:12:23Z"||
        cfg.RootBaselines[0].BaselineCompletion!="sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"||
        cfg.RootBaselines[1].Baseline ||
        cfg.RootBaselines[1].BaselineDate!="never"||
        cfg.RootBaselines[1].BaselineCompletion!="never"{
        t.Fatalf("incorrect root baseline metadata: %+v",cfg.RootBaselines)
    }
    for _,bad:=range []string{
        "  baselineDate: 2026-11-12T12:12:23Z",
        "  baseline: true\n  baselineDate: never",
        "  baseline: true\n  baselineDate: 2026-11-12T12:12:23Z",
        "  baseline: true\n  baselineDate: 2026-11-12T12:12:23Z\n  baselineCompletion: sha256:abc",
        "  baseline: true\n  baselineDate: 2026-11-12T12:12:23Z\n  baselineCompletion: sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "  baseline: false\n  baselineDate: never\n  baselineCompletion: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "  baseline: false\n  baselineDate: 2026-11-12T12:12:23Z",
        "  baseline: true\n  baselineDate: 11-12-2026 12:12:23",
        "  baseline: true\n  baselineDate: 2026-11-12T12:12:23Z\n  baselineDate: 2026-11-12T12:12:23Z",
    }{
        prefix:=`version_id: 1.1
governed_root: G:\FI-Test
`
        _,err:=Parse(strings.NewReader(prefix+bad))
        if err==nil{t.Errorf("accepted invalid metadata %q",bad)}
    }
}
