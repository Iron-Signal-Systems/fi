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


func TestVolumeSourceRequiresExplicitCurrentRootLifecycleFields(t *testing.T){
    const fields = "  baseline: false\n  baselineDate: never\n  baselineCompletion: never\n"
    const settings = `
collector.usn_mode = volume-source-v1
collector.usn_capture_every = 200ms
collector.usn_processing_every = 1s
collector.usn_observation_every = 2s
collector.usn_observation_max_objects_per_segment = 2048
collector.usn_capture_max_bytes = 17179869184
collector.usn_capture_min_free_bytes = 2147483648
storage.custody_root = C:\FI
storage.usn_capture_dir = C:\FI\volumes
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
    makeConfig:=func(fields string)string{
        return "version_id: 1.1\n"+
            "governed_root: G:\\FI-Test\n"+
            fields+settings
    }
    if _,err:=Parse(strings.NewReader(makeConfig(fields)));err!=nil{
        t.Fatalf("current installation root metadata rejected: %v",err)
    }
    for _,missing:=range []string{
        "  baseline: false\n","  baselineDate: never\n","  baselineCompletion: never\n",
    }{
        malformed:=strings.Replace(makeConfig(fields),missing,"",1)
        if _,err:=Parse(strings.NewReader(malformed));err==nil{
            t.Fatalf("volume-source startup accepted missing %q",strings.TrimSpace(missing))
        }
    }
}

func TestBaselineCPUQuotaConfiguration(t *testing.T){
    base:=validVersion11OperationalConfiguration()
    def,err:=Parse(strings.NewReader(base))
    if err!=nil{t.Fatal(err)}
    if def.Baseline.MaxCPUPercent!=DefaultBaselineCPUMaxPercent{
        t.Fatalf("omitted baseline cap = %d, want %d",def.Baseline.MaxCPUPercent,DefaultBaselineCPUMaxPercent)
    }
    for _,tt:=range []struct{raw string;want int}{
        {"1",1},{"25",25},{"50",50},{"75",75},{"100",100},
    }{
        cfg,err:=Parse(strings.NewReader(base+"baseline.max_cpu_percent = "+tt.raw+"\n"))
        if err!=nil{t.Fatalf("%s was rejected: %v",tt.raw,err)}
        if cfg.Baseline.MaxCPUPercent!=tt.want{
            t.Fatalf("configured %s was parsed as %d",tt.raw,cfg.Baseline.MaxCPUPercent)
        }
    }
    for _,bad:=range []string{
        "0","101","-1","1000","foo","50.0","50%","",
    }{
        _,err:=Parse(strings.NewReader(base+"baseline.max_cpu_percent = "+bad+"\n"))
        if err==nil{t.Fatalf("invalid baseline quota %q was accepted",bad)}
    }
    duplicate:=base+"baseline.max_cpu_percent = 50\nbaseline.max_cpu_percent = 75\n"
    if _,err:=Parse(strings.NewReader(duplicate));err==nil{
        t.Fatal("duplicate baseline.max_cpu_percent accepted")
    }
}

func TestBaselineWorkersConfiguration(t *testing.T){
    base:=validVersion11OperationalConfiguration()
    defaults,err:=Parse(strings.NewReader(base))
    if err!=nil{t.Fatal(err)}
    if defaults.Baseline.Workers!=DefaultBaselineWorkers{
        t.Fatalf("omitted worker count=%d, want %d",defaults.Baseline.Workers,DefaultBaselineWorkers)
    }
    for _,tt:=range []struct{raw string;count int}{
        {"1",1},{"4",4},{"8",8},{"16",16},{"32",32},
    }{
        value,err:=Parse(strings.NewReader(base+"baseline.workers = "+tt.raw+"\n"))
        if err!=nil{t.Fatalf("worker count %s rejected: %v",tt.raw,err)}
        if value.Baseline.Workers!=tt.count{
            t.Fatalf("worker count %s parsed as %d",tt.raw,value.Baseline.Workers)
        }
    }
    for _,bad:=range []string{"0","33","-1","3.5","unlimited","100",""}{
        if _,err:=Parse(strings.NewReader(base+"baseline.workers = "+bad+"\n"));err==nil{
            t.Fatalf("unsafe baseline worker count %q accepted",bad)
        }
    }
    if _,err:=Parse(strings.NewReader(base+"baseline.workers = 4\nbaseline.workers = 8\n"));err==nil{
        t.Fatal("duplicate baseline worker directive accepted")
    }
}


func TestIndependentBaselineWorkerConfiguration(t *testing.T) {
    base := validVersion11OperationalConfiguration()
    for _, tt := range []struct {
        name, directives string
        governed, server int
    }{
        {"defaults", "", DefaultBaselineWorkers, DefaultBaselineWorkers},
        {"common", "baseline.workers = 4\n", 4, 4},
        {"governed only", "baseline.governed_workers = 16\n", 16, DefaultBaselineWorkers},
        {"server only", "baseline.workers = 4\nbaseline.server_workers = 2\n", 4, 2},
        {"both override common", "baseline.governed_workers = 32\nbaseline.server_workers = 1\nbaseline.workers = 4\n", 32, 1},
    } {
        t.Run(tt.name, func(t *testing.T) {
            cfg, err := Parse(strings.NewReader(base + tt.directives))
            if err != nil { t.Fatal(err) }
            if cfg.Baseline.GovernedWorkers != tt.governed || cfg.Baseline.ServerWorkers != tt.server {
                t.Fatalf("governed=%d server=%d want %d/%d", cfg.Baseline.GovernedWorkers, cfg.Baseline.ServerWorkers, tt.governed, tt.server)
            }
            if cfg.Baseline.MaxCPUPercent != DefaultBaselineCPUMaxPercent {
                t.Fatal("worker override changed aggregate CPU ceiling")
            }
        })
    }
    for _, key := range []string{"baseline.governed_workers", "baseline.server_workers"} {
        for _, raw := range []string{"0", "33", "-1", "1.5", "unlimited", ""} {
            if _, err := Parse(strings.NewReader(base + key + " = " + raw + "\n")); err == nil {
                t.Fatalf("invalid %s=%q accepted", key, raw)
            }
        }
        if _, err := Parse(strings.NewReader(base + key + " = 4\n" + key + " = 8\n")); err == nil {
            t.Fatalf("duplicate %s accepted", key)
        }
    }
}
