// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func TestIndependentQueueSelectsOnlyReleasedAndResumesActive(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	source := filepath.Join(root, "producer", "spool")
	claims := filepath.Join(root, "sender", "claims")
	if err := os.MkdirAll(claims, 0700); err != nil {
		t.Fatal(err)
	}
	w, err := spool.NewWriter(source, 1, spool.CollectorIdentity{ExecutablePath: "fixture", ExecutableSHA256: strings.Repeat("a", 64)})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := w.Append("Fixture", "scope", map[string]int{"i": i}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	batches := w.FinalizedBatches()
	if len(batches) != 3 {
		t.Fatal("expected three batches")
	}
	if err := os.MkdirAll(filepath.Join(filepath.Dir(source), "release"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, found, err := NextIndependentClaim(ctx, source, claims, "test-source", 1<<20); err != nil || found {
		t.Fatalf("unreleased work selected: %t %v", found, err)
	}
	releaseClaimFixtures(t, source, batches[1:2])
	c, found, err := NextIndependentClaim(ctx, source, claims, "test-source", 1<<20)
	if err != nil || !found || len(c.Members) != 1 || c.Members[0].BatchID != batches[1].Manifest.BatchID {
		t.Fatalf("wrong released selection: %+v %t %v", c, found, err)
	}
	releaseClaimFixtures(t, source, batches[:1])
	recovered, found, err := NextIndependentClaim(ctx, source, claims, "test-source", 1<<20)
	if err != nil || !found || recovered.GenerationID != c.GenerationID || len(recovered.Members) != 1 || recovered.Members[0] != c.Members[0] {
		t.Fatalf("active claim replaced: %+v %t %v", recovered, found, err)
	}
	if done, err := ResumeAcknowledgedIndependentClaim(ctx, source, claims, "test-source"); err != nil || done {
		t.Fatalf("unacknowledged claim completed: %t %v", done, err)
	}
	if err := os.WriteFile(filepath.Join(independentClaimDir(claims), "acknowledgement.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if done, err := ResumeAcknowledgedIndependentClaim(ctx, source, claims, "test-source"); err == nil || done {
		t.Fatal("malformed acknowledgement authorized retirement")
	}
	for _, batch := range batches {
		if _, err := spool.VerifyManifest(batch.ManifestPath); err != nil {
			t.Fatal("queue modified producer source")
		}
	}
}

func TestIndependentSpilloverUsesOriginalReleaseSource(t *testing.T) {
 ctx := context.Background()
 root := t.TempDir()
 working := filepath.Join(root, "working", "spool")
 spill := filepath.Join(root, "spill", "spool")
 claims := filepath.Join(root, "spill", "generation-raw")
 if err := os.MkdirAll(claims, 0700); err != nil { t.Fatal(err) }
 identity := spool.CollectorIdentity{ExecutablePath: "fixture", ExecutableSHA256: strings.Repeat("a", 64)}
 primary, err := spool.NewWriter(working, 1, identity)
 if err != nil { t.Fatal(err) }
 if err := primary.Close(); err != nil { t.Fatal(err) }
 w, err := spool.NewWriter(spill, 1, identity)
 if err != nil { t.Fatal(err) }
 if err := w.Append("Fixture", "scope", map[string]int{"i": 1}); err != nil { t.Fatal(err) }
 if err := w.Close(); err != nil { t.Fatal(err) }
 batches := w.FinalizedBatches()
 if len(batches) != 1 { t.Fatal("expected one spillover batch") }
 for _, source := range []string{working, spill} {
  if err := os.MkdirAll(filepath.Join(filepath.Dir(source), "release"), 0700); err != nil { t.Fatal(err) }
 }
 // A proof in the alternate namespace must not authorize delivery.
 releaseClaimFixtures(t, spill, batches)
 eligible, err := snapshotIndependentRolloverFrom(ctx, spill, working)
 if err != nil || len(eligible) != 0 { t.Fatalf("foreign release admitted: %v %v", eligible, err) }
 if _, found, err := nextIndependentClaimFrom(ctx, spill, claims, working, "test-source", 1<<20, nil, nil); err != nil || found {
  t.Fatalf("unreleased spillover selected: %t %v", found, err)
 }
 releaseClaimFixtures(t, working, batches)
 eligible, err = snapshotIndependentRolloverFrom(ctx, spill, working)
 if err != nil || len(eligible) != 1 { t.Fatalf("original release not found: %v %v", eligible, err) }
 c, found, err := nextIndependentClaimFrom(ctx, spill, claims, working, "test-source", 1<<20, eligible, nil)
 if err != nil || !found || len(c.Members) != 1 || c.Members[0].BatchID != batches[0].Manifest.BatchID {
  t.Fatalf("wrong spillover membership: %+v %t %v", c, found, err)
 }
 physical, err := spool.PhysicalSpoolDir(spill)
 if err != nil || c.ProducerSpool != physical { t.Fatalf("claim not bound to physical spillover: %q %v", c.ProducerSpool, err) }
 recovered, found, err := nextIndependentClaimFrom(ctx, spill, claims, working, "test-source", 1<<20, nil, nil)
 if err != nil || !found || recovered.GenerationID != c.GenerationID { t.Fatalf("spillover claim not recovered: %+v %t %v", recovered, found, err) }
}
