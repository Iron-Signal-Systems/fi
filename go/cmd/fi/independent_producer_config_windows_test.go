// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
	"testing"

	"github.com/Iron-Signal-Systems/fi/go/internal/config"
	"github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

func TestIndependentProducerConfigExactOwnership(t *testing.T) {
	base := config.Config{
		VersionID: config.Version11,
		Collector: config.CollectorSettings{USNMode: "volume-source-v1"},
		Source: config.SourceSettings{ID: "iss-fs-22b.iss.local"},
		Storage: config.StorageSettings{
			CustodyRoot: `C:\FI\custody`,
			StateDir: `C:\FI\custody\state`,
			SpoolDir: `C:\FI\custody\spool`,
			StageDir: `C:\FI\custody\stage`,
			USNCaptureDir: `C:\FI\custody\volumes`,
		},
		Spool: config.SpoolSettings{MaxBatchRecords: 262144, MaxRecordBytes: 64<<20, TargetBatchBytes: 32<<20},
		GovernedRoots: []string{`G:\FI-Test`},
	}
	layout, err := ficustody.NewIndependentWindowsLayout(base.Storage.CustodyRoot)
	if err != nil { t.Fatal(err) }
	seen := map[string]bool{}
	for _, id := range ficustody.ProducerIDs() {
		got, err := deriveIndependentProducerConfig(base, id)
		if err != nil { t.Fatal(err) }
		want, err := layout.Producer(id)
		if err != nil { t.Fatal(err) }
		if got.paths != want || got.policy.Directory != want.Spool || got.policy.ReleaseDirectory != want.Release ||
			got.operational.Storage.StateDir != want.State || got.operational.Storage.SpoolDir != want.Spool ||
			got.operational.Storage.USNCaptureDir != want.Capture || got.operational.Storage.StageDir != "" {
			t.Fatalf("invalid projected role %s: %+v", id, got)
		}
		for _, p := range []string{want.State, want.Spool, want.Release} {
			if seen[p] { t.Fatalf("shared writer path %s", p) }
			seen[p] = true
		}
		if got.policy.TargetBatchBytes != base.Spool.TargetBatchBytes || got.policy.MaxBatchRecords != base.Spool.MaxBatchRecords ||
			got.operational.Source.ID != base.Source.ID {
			t.Fatal("source identity or batching changed")
		}
		got.operational.GovernedRoots[0] = "changed"
		if base.GovernedRoots[0] != `G:\FI-Test` { t.Fatal("shared config mutated") }
	}
	if base.Storage.SpoolDir != `C:\FI\custody\spool` { t.Fatal("legacy config mutated") }
	if _, err := deriveIndependentProducerConfig(base, ficustody.ProducerID("sender")); err == nil {
		t.Fatal("sender accepted as producer")
	}
}
