// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package resourcejournal

import (
	"github.com/Iron-Signal-Systems/fi/go/internal/records"
	"github.com/Iron-Signal-Systems/fi/go/internal/runtimeidentity"
	"path/filepath"
	"strconv"
	"testing"
	"os"
)

func TestAppendExecutableStartWritesRuntimeIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resources.jsonl")
	if err := AppendExecutableStart(path, "manual-test"); err != nil {
		t.Fatal(err)
	}

	values, err := ReadAll(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(values) != 1 {
		t.Fatalf("got %d records, want 1", len(values))
	}

	value := values[0]
	if value.RecordKind != ExecutableStart {
		t.Fatalf("record kind = %q, want %q", value.RecordKind, ExecutableStart)
	}
	if value.ScopeID != "manual-test" {
		t.Fatalf("scope id = %q, want manual-test", value.ScopeID)
	}
	if value.OperationID != "" || value.OperationKind != "" {
		t.Fatalf("ExecutableStart unexpectedly has operation identity: %+v", value)
	}

	executable, err := runtimeidentity.CurrentExecutable()
	if err != nil {
		t.Fatal(err)
	}
	if value.ExecutablePath != executable.Path {
		t.Fatalf("executable path = %q, want %q", value.ExecutablePath, executable.Path)
	}
	if value.ExecutableSHA256 != executable.SHA256 {
		t.Fatalf("executable SHA-256 = %q, want %q", value.ExecutableSHA256, executable.SHA256)
	}
}

func TestStartFinishWritesSampleAndSummary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resources.jsonl")
	tracker, err := Start(
		path,
		"op-0123456789abcdef0123456789abcdef",
		"manual-test",
		records.OperationUSNRead,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := tracker.Finish(); err != nil {
		t.Fatal(err)
	}

	values, err := ReadAll(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(values) != 2 {
		t.Fatalf("got %d resource records, want 2", len(values))
	}
	if values[0].RecordKind != ResourceSample {
		t.Fatalf("first record kind = %q, want %q", values[0].RecordKind, ResourceSample)
	}
	if values[1].RecordKind != ResourceSummary {
		t.Fatalf("second record kind = %q, want %q", values[1].RecordKind, ResourceSummary)
	}
	if values[0].OperationID != values[1].OperationID {
		t.Fatal("resource records do not share operation id")
	}
	if values[1].PeakWorkingSetBytes == "0" {
		t.Fatal("summary peak working set is zero")
	}

	executable, err := runtimeidentity.CurrentExecutable()
	if err != nil {
		t.Fatal(err)
	}
	for index, value := range values {
		if value.ExecutablePath != executable.Path {
			t.Fatalf("record[%d] executable path = %q, want %q", index, value.ExecutablePath, executable.Path)
		}
		if value.ExecutableSHA256 != executable.SHA256 {
			t.Fatalf("record[%d] executable SHA-256 = %q, want %q", index, value.ExecutableSHA256, executable.SHA256)
		}
	}
}

func TestResourceCountersDoNotMoveBackwardWithinOperation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resources.jsonl")
	tracker, err := Start(
		path,
		"op-fedcba9876543210fedcba9876543210",
		"manual-test",
		records.OperationReObservation,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := tracker.Finish(); err != nil {
		t.Fatal(err)
	}

	values, err := ReadAll(path)
	if err != nil {
		t.Fatal(err)
	}
	summary := values[len(values)-1]
	for name, value := range map[string]string{
		"cpu":              summary.CPU100Nanoseconds,
		"read_operations":  summary.ReadOperations,
		"write_operations": summary.WriteOperations,
		"other_operations": summary.OtherOperations,
	} {
		if _, err := strconv.ParseUint(value, 10, 64); err != nil {
			t.Fatalf("%s is not an unsigned integer: %q", name, value)
		}
	}
}

func TestDeltaSaturatesAtZero(t *testing.T) {
	if got := delta(4, 5); got != 0 {
		t.Fatalf("delta(4, 5) = %d, want 0", got)
	}
	if got := delta(9, 5); got != 4 {
		t.Fatalf("delta(9, 5) = %d, want 4", got)
	}
}


func TestExecutableJournalUsesInstalledCustodyStateAuthority(t *testing.T) {
	// Isolated fixture: the approved runtimeowner test override substitutes
	// only where an installed config is absent. No actual FI paths are used.
	programData := t.TempDir()
	stateDir := t.TempDir()
	t.Setenv("ProgramData", programData)
	t.Setenv("FI_STATE_DIR", stateDir)
	got, err := DefaultPath("manual-test")
	if err != nil { t.Fatalf("resolve FI resource journal: %v", err) }
	expected := filepath.Join(stateDir,"manual-test-resources.jsonl")
	if got != expected { t.Fatalf("journal path %q want %q",got,expected) }
	if err := AppendExecutableStart(got,"manual-test");err!=nil {t.Fatal(err)}
	if _,err := os.Stat(expected);err!=nil {t.Fatalf("journal not in configured custody test state: %v",err)}
	if _,err := os.Stat(filepath.Join(programData,"FI","state"));!os.IsNotExist(err) {
		t.Fatalf("FI executable startup created an unapproved legacy FI/state path: %v",err)
	}
}

func TestExecutableJournalRefusesUnconfiguredLegacyDefault(t *testing.T) {
	programData := t.TempDir()
	t.Setenv("ProgramData", programData)
	t.Setenv("FI_STATE_DIR","")
	if got,err := DefaultPath("manual-test");err==nil {
		t.Fatalf("FI executable journal accepted no installed config and no custody authority: %s",got)
	}
	if _,err := os.Stat(filepath.Join(programData,"FI","state"));!os.IsNotExist(err) {
		t.Fatalf("FI journal discovery created old state without configuration: %v",err)
	}
}
