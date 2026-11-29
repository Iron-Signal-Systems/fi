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

func TestVolumeSourceSenderRunningOwnershipFailsClosed(t *testing.T) {
	valid := ServiceState{
		Name: "FISender",
		Presence: presencePresent,
		StartType: "Automatic",
		State: "Running",
		ProcessID: 42,
	}
	if err := verifyRunningSenderOwnership(valid, []uint32{42}); err != nil {
		t.Fatalf("Automatic/Running SCM sender should be accepted: %v", err)
	}
	for _, tc := range []struct {
		name string
		mutate func(*ServiceState)
		processIDs []uint32
		want string
	}{
		{"absent", func(s *ServiceState) { s.Presence = presenceAbsent }, []uint32{42}, "Automatic/Running"},
		{"unknown", func(s *ServiceState) { s.Presence = presenceUnknown }, []uint32{42}, "Automatic/Running"},
		{"manual", func(s *ServiceState) { s.StartType = "Manual" }, []uint32{42}, "Automatic/Running"},
		{"stopped", func(s *ServiceState) { s.State = "Stopped" }, []uint32{42}, "Automatic/Running"},
		{"zero SCM PID", func(s *ServiceState) { s.ProcessID = 0 }, nil, "nonzero SCM PID"},
		{"missing sender process", func(s *ServiceState) {}, nil, "process ownership mismatch"},
		{"orphan sender", func(s *ServiceState) {}, []uint32{99}, "process ownership mismatch"},
		{"duplicate sender processes", func(s *ServiceState) {}, []uint32{42, 99}, "process ownership mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender := valid
			tc.mutate(&sender)
			err := verifyRunningSenderOwnership(sender, tc.processIDs)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error=%v, wanted substring %q", err, tc.want)
			}
		})
	}
}
