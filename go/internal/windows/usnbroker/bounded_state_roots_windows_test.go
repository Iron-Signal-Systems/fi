// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package usnbroker

import (
	"github.com/Iron-Signal-Systems/fi/go/internal/serverbaseline"
	"testing"
)

func TestBoundedBrokerStateRootsAreExactAndFrozen(t *testing.T) {
	snap, err := newAuthoritySnapshot([]string{`G:\FI-Test`}, brokerHostTestSources(t))
	if err != nil {
		t.Fatal(err)
	}
	for name, roots := range map[string]map[string]string{
		"missing":      {"C": `C:\FI\collector\state`},
		"wrong volume": {"C": `C:\FI\collector\state`, "G": `C:\FI\collector\other`},
		"relative":     {"C": `C:\FI\collector\state`, "G": `state`},
		"foreign":      {"C": `C:\FI\collector\state`, "G": `G:\FI-Work\collector\state`, "D": `D:\FI\state`},
	} {
		t.Run(name, func(t *testing.T) {
			copy := snap
			if err := copy.bindServerStateRoots(roots); err == nil {
				t.Fatal("invalid route admitted")
			}
		})
	}
	roots := map[string]string{"C": `C:\FI\collector\state`, "G": `G:\FI-Work\collector\state`}
	if err := snap.bindServerStateRoots(roots); err != nil {
		t.Fatal(err)
	}
	roots["G"] = `G:\other`
	if snap.serverStateRoots["G"] != `G:\FI-Work\collector\state` {
		t.Fatal("caller mutated frozen route")
	}
}

// The run-authorization test needs no real G: disk on Windows CI. Install
// test markers in separate temporary namespaces and exercise the same
// request-time lookup with a test-local, already frozen route map.
func TestBoundedBrokerNeverFallsBackToAnchorRun(t *testing.T) {
	snap, err := newAuthoritySnapshot([]string{`G:\FI-Test`}, brokerHostTestSources(t))
	if err != nil {
		t.Fatal(err)
	}
	anchor, local := t.TempDir(), t.TempDir()
	source := snap.serverSources["G"]
	attempt, _, err := serverbaseline.OpenInitial(local, source)
	if err != nil {
		t.Fatal(err)
	}
	snap.serverStateRoots = map[string]string{"C": anchor, "G": local}
	req := request{Operation: operationServerBaselineSACL, GovernedRoot: source.Root, BaselineScopeID: source.CaptureScopeID, BaselineRunID: attempt.RunID, FileReferenceNumber: 5, SequenceNumber: 1}
	if _, err := snap.authorizeServerBaselineSACL(anchor, req); err != nil {
		t.Fatalf("volume-local run denied: %v", err)
	}
	delete(snap.serverStateRoots, "G")
	if _, err := snap.authorizeServerBaselineSACL(local, req); err == nil {
		t.Fatal("missing route fell back to caller root")
	}
	snap.serverStateRoots["G"] = anchor
	if _, err := snap.authorizeServerBaselineSACL(local, req); err == nil {
		t.Fatal("wrong local root fell back to caller root")
	}
}
