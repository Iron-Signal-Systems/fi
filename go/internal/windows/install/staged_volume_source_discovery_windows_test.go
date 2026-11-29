// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package install

import (
	"strings"
	"testing"
)

func TestVolumeSourceDiscoveryRequiresAutomaticRunningServices(t *testing.T) {
	for _, tc := range []struct {
		mode, name, start, state string
	}{
		{"volume-source-v1", "FICollector", "Automatic", "Running"},
		{"volume-source-v1", "FISender", "Automatic", "Running"},
		{"volume-source-v1", "FIUSNReader", "Automatic", "Running"},
		{"volume-source-v1", "FIObjReader", "Automatic", "Running"},
		{"volume-source-v1", "FICRLRefresher", "Automatic", "Running"},
        {"volume-source-v1", "FIRootConfigUpdater", "Automatic", "Running"},
		{"", "FICollector", "Automatic", "Running"},
		{"", "FISender", "Automatic", "Running"},
		{"legacy", "FISender", "Automatic", "Running"},
	} {
		start, state := expectedFIServiceDiscoveryRuntime(tc.mode, tc.name)
		if start != tc.start || state != tc.state {
			t.Errorf("mode=%q name=%q got=%s/%s want=%s/%s",
				tc.mode, tc.name, start, state, tc.start, tc.state)
		}
	}
}

func TestVolumeSourceStagedSenderOwnershipFailsClosed(t *testing.T) {
	valid := ServiceState{
		Name: "FISender",
		Presence: presencePresent,
		StartType: "Manual",
		State: "Stopped",
		ProcessID: 0,
	}
	if err := verifyStagedSenderOwnership(valid, nil); err != nil {
		t.Fatalf("expected valid staged sender: %v", err)
	}
	for _, tc := range []struct {
		name string
		mutate func(*ServiceState)
		processIDs []uint32
		want string
	}{
		{"absent", func(s *ServiceState) { s.Presence = presenceAbsent }, nil, "present Manual/Stopped"},
		{"unknown", func(s *ServiceState) { s.Presence = presenceUnknown }, nil, "present Manual/Stopped"},
		{"automatic", func(s *ServiceState) { s.StartType = "Automatic" }, nil, "present Manual/Stopped"},
		{"running", func(s *ServiceState) { s.State = "Running" }, nil, "present Manual/Stopped"},
		{"nonzero SCM PID", func(s *ServiceState) { s.ProcessID = 42 }, nil, "pid=42"},
		{"orphan sender", func(s *ServiceState) {}, []uint32{42}, "unauthorized"},
	} {
		sender := valid
		tc.mutate(&sender)
		err := verifyStagedSenderOwnership(sender, tc.processIDs)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error=%v, want substring %q", tc.name, err, tc.want)
		}
	}
}
