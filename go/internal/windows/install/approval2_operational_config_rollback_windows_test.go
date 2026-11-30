// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package install

import (
	"path/filepath"
	"os"
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestJoinApproval2RollbackFailurePreservesPrimaryFailure(
	t *testing.T,
) {
	t.Parallel()

	primary := errors.New(
		"synthetic operational mutation failure",
	)

	got := joinApproval2RollbackFailure(
		primary,
		"synthetic rollback",
		func() error {
			return nil
		},
	)

	if !errors.Is(
		got,
		primary,
	) {
		t.Fatalf(
			"primary failure was not preserved: %v",
			got,
		)
	}
}

func TestJoinApproval2RollbackFailureReportsRollbackFailure(
	t *testing.T,
) {
	t.Parallel()

	primary := errors.New(
		"synthetic operational mutation failure",
	)

	rollback := errors.New(
		"synthetic operational rollback failure",
	)

	got := joinApproval2RollbackFailure(
		primary,
		"rollback activated FI operational configuration",
		func() error {
			return rollback
		},
	)

	if !errors.Is(
		got,
		primary,
	) {
		t.Fatalf(
			"primary failure was not preserved: %v",
			got,
		)
	}

	if !errors.Is(
		got,
		rollback,
	) {
		t.Fatalf(
			"rollback failure was not preserved: %v",
			got,
		)
	}

	for _, expected := range []string{
		"synthetic operational mutation failure",
		"synthetic operational rollback failure",
		"rollback activated FI operational configuration",
	} {
		if !strings.Contains(
			got.Error(),
			expected,
		) {
			t.Fatalf(
				"combined error missing %q: %v",
				expected,
				got,
			)
		}
	}
}

func TestJoinApproval2RollbackFailureHandlesNilRollback(
	t *testing.T,
) {
	t.Parallel()

	primary := errors.New(
		"synthetic operational mutation failure",
	)

	got := joinApproval2RollbackFailure(
		primary,
		"",
		nil,
	)

	if !errors.Is(
		got,
		primary,
	) {
		t.Fatalf(
			"nil rollback changed primary failure: %v",
			got,
		)
	}
}


func TestApproval2OperationalRollbackNeverRecursivelyDeletesOriginalSourceEvidence(t *testing.T){
	parent:=t.TempDir()
	custody:=filepath.Join(parent,"custody")
	source:=filepath.Join(custody,"volumes")
	original:=filepath.Join(source,"volume-verified","capture-owner.lock")
	if err:=os.MkdirAll(filepath.Dir(original),0700);err!=nil{t.Fatal(err)}
	payload:=[]byte("FI ORIGINAL SOURCE CURSOR, DO NOT DELETE")
	if err:=os.WriteFile(original,payload,0600);err!=nil{t.Fatal(err)}
	err:=rollbackApproval2CreatedDirectories([]string{custody,source})
	if err==nil{t.Fatal("rollback incorrectly reported recursive source evidence deletion as safe")}
	if !strings.Contains(err.Error(),"retained"){
		t.Fatalf("rollback failed to identify deliberately retained FI custody: %v",err)
	}
	got,readErr:=os.ReadFile(original)
	if readErr!=nil || !bytes.Equal(got,payload){
		t.Fatalf("FI rollback erased or altered original source custody: %v",readErr)
	}
}

func TestApproval2OperationalRollbackRemovesOnlyEmptyCreatedDirectories(t *testing.T){
	parent:=t.TempDir()
	custody:=filepath.Join(parent,"custody")
	source:=filepath.Join(custody,"volumes")
	if err:=os.MkdirAll(source,0700);err!=nil{t.Fatal(err)}
	if err:=rollbackApproval2CreatedDirectories([]string{custody,source});err!=nil {
		t.Fatalf("empty transaction directories must roll back: %v",err)
	}
	if _,err:=os.Lstat(custody);!errors.Is(err,os.ErrNotExist){
		t.Fatalf("empty FI transaction-owned directory remained: %v",err)
	}
}
