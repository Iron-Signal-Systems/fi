// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package spool

import "testing"

func TestForgetFinalizedBatchesRetainsOnlyUncheckpointedSuffix(t *testing.T) {
	w := &Writer{finalized: []FinalizedBatch{{ManifestPath:"one"},{ManifestPath:"two"},{ManifestPath:"three"}}}
	if err := w.ForgetFinalizedBatches(2); err != nil { t.Fatal(err) }
	got := w.FinalizedBatches()
	if len(got) != 1 || got[0].ManifestPath != "three" { t.Fatalf("wrong suffix: %+v", got) }
	if err := w.ForgetFinalizedBatches(2); err == nil { t.Fatal("invalid retirement accepted") }
	if err := w.ForgetFinalizedBatches(1); err != nil { t.Fatal(err) }
	if w.finalized != nil { t.Fatal("checkpointed publication history retained") }
}
