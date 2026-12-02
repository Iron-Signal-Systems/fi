// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestCommittedObservationGroupReadOnlyHandoff(t *testing.T) {
	intervals := groupedSourceFixture(t)
	first := intervals[0].Segment.Batch
	dir := filepath.Join(t.TempDir(), "capture")
	anchor := Cursor{Version: SchemaVersion, ScopeID: first.ScopeID, JournalID: first.JournalID, VolumeIdentity: first.VolumeIdentity, NextUSN: first.StartUSN}
	if err := Initialize(dir, anchor); err != nil {
		t.Fatal(err)
	}
	store, err := Open(dir, DefaultMaxPendingBytes)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range intervals {
		if err := store.Append(x.Segment.Batch); err != nil {
			t.Fatal(err)
		}
	}
	assertWaiting := func() {
		t.Helper()
		if segments, err := ReadCommittedObservationGroup(dir, anchor); err != nil || len(segments) != 0 {
			t.Fatalf("uncommitted observation admission: %d, %v", len(segments), err)
		}
	}
	assertWaiting()
	selected, _, err := store.NextPublicationGroup()
	if err != nil || len(selected) != 2 {
		t.Fatalf("group selection: %v", err)
	}
	if err := store.BeginPublicationGroup(selected); err != nil {
		t.Fatal(err)
	}
	assertWaiting()
	proof, err := VerifyVolumePublicationGroup(context.Background(), intervals, writeGroupFixture(t, intervals, false))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CommitPublicationGroup(proof); err != nil {
		t.Fatal(err)
	}
	committed := store.ProcessingCursor()
	// Model receipt present but the source cursor transition not yet durable.
	if err := atomicWrite(filepath.Join(dir, processedName), mustJSON(anchor)); err != nil {
		t.Fatal(err)
	}
	assertWaiting()
	if err := atomicWrite(filepath.Join(dir, processedName), mustJSON(committed)); err != nil {
		t.Fatal(err)
	}
	snapshot := func() map[string]string {
		t.Helper()
		files, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, f := range files {
			if f.IsDir() {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(dir, f.Name()))
			if err != nil {
				t.Fatal(err)
			}
			out[f.Name()] = string(raw)
		}
		return out
	}
	before := snapshot()
	for i := 0; i < 2; i++ {
		got, err := ReadCommittedObservationGroup(dir, anchor)
		if err != nil || !reflect.DeepEqual(groupIDs(got), groupIDs(selected)) {
			t.Fatalf("read-only replay differs: %v", err)
		}
	}
	if !reflect.DeepEqual(before, snapshot()) {
		t.Fatal("observation reader changed source custody")
	}
	if got, err := ReadCommittedObservationGroup(dir, committed); err != nil || len(got) != 0 {
		t.Fatalf("committed end should wait: %v", err)
	}
	foreign := anchor
	foreign.ScopeID += "-foreign"
	if _, err := ReadCommittedObservationGroup(dir, foreign); err == nil {
		t.Fatal("foreign source accepted")
	}
	if err := os.Remove(groupReceiptPath(dir, anchor.NextUSN)); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCommittedObservationGroup(dir, anchor); err == nil {
		t.Fatal("missing committed receipt accepted")
	}
}
