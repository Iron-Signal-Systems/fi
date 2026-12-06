// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package config

import (
	"testing"
	"time"
)

func TestPublicationSettingsExplicitValues(t *testing.T) {
	var p PublicationSettings
	for key, raw := range map[string]string{
		"spool.streaming_target_batch_bytes": "16777216",
		"baseline.checkpoint_every":          "45s",
		"spool.batch_max_age": "3m",
		"baseline.checkpoint_entries":        "2048",
		"usn.publication_every":              "2m",
		"usn.publication_group_max_bytes":    "100663296",
	} {
		ok, err := assignPublicationSetting(&p, key, raw)
		if !ok || err != nil {
			t.Fatalf("%s: %v %v", key, ok, err)
		}
	}
	want := PublicationSettings{StreamingTargetBatchBytes: 16 << 20, BatchMaxAge:3*time.Minute, BaselineCheckpointEvery: 45 * time.Second, BaselineCheckpointEntries: 2048, USNPublicationEvery: 2 * time.Minute, USNGroupMaxBytes: 96 << 20}
	if p != want {
		t.Fatalf("got %+v want %+v", p, want)
	}
	for _, key := range []string{"spool.streaming_target_batch_bytes", "spool.batch_max_age", "baseline.checkpoint_every", "baseline.checkpoint_entries", "usn.publication_every", "usn.publication_group_max_bytes"} {
		if ok, err := assignPublicationSetting(&p, key, "0"); !ok || err == nil {
			t.Fatalf("invalid zero accepted: %s", key)
		}
	}
	c := Config{ProducerResources: ProducerResourceSettings{Publication: p}}
	if ResolvePublicationSettings(&c) == nil {
		t.Fatal("bounded-only publication settings accepted without bounded layout")
	}
}

func TestPublicationSettingsDefaultsAndExplicitOverride(t *testing.T) {
	c := Config{BoundedStorage: BoundedStorageSettings{WorkingMultiplier: 3}, Spool: SpoolSettings{TargetBatchBytes: 128 << 20, MaxRecordBytes: 64 << 20}}
	c.ProducerResources.Publication.BaselineCheckpointEntries = 2048
	if err := ResolvePublicationSettings(&c); err != nil {
		t.Fatal(err)
	}
	p := c.ProducerResources.Publication
	if p.BatchMaxAge != 5*time.Minute || p.StreamingTargetBatchBytes != 32<<20 || p.BaselineCheckpointEvery != 30*time.Second || p.BaselineCheckpointEntries != 2048 || p.USNPublicationEvery != 290*time.Second || p.USNGroupMaxBytes != 128<<20 {
		t.Fatalf("defaults or override lost: %+v", p)
	}
	if err := ResolvePublicationSettings(&c); err != nil || p != c.ProducerResources.Publication {
		t.Fatal("resolution is not idempotent")
	}
	c.ProducerResources.Publication.StreamingTargetBatchBytes = 129 << 20
	if ResolvePublicationSettings(&c) == nil {
		t.Fatal("streaming target above spool target accepted")
	}
	c.ProducerResources.Publication = p
	c.ProducerResources.Publication.USNGroupMaxBytes = MaxPublicationGroupDataBytes + 1
	if ResolvePublicationSettings(&c) == nil {
		t.Fatal("group exceeds memory safety ceiling")
	}
	c.ProducerResources.Publication = p
	c.ProducerResources.Publication.USNGroupMaxBytes = c.Spool.MaxRecordBytes - 1
	if ResolvePublicationSettings(&c) == nil {
		t.Fatal("group cannot admit configured max record")
	}
}
