// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Iron-Signal-Systems/fi/go/internal/config"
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
        {"volume-source-v1", "FIGovernedRootCollector", "Automatic", "Running"},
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

 
// Phase 2 calls Discover() again after writing the approved fi.conf. That
// readback must not drop custody_root: otherwise the native custody ACL
// transaction rejects the original source queue despite a valid FI v1 config.
func TestFreshVolumeSourceDiscoveryRetainsNativeCustodyFromApprovedConfig(t *testing.T) {
	t.Setenv("ProgramData", t.TempDir())
	report := deploymentConfigTestReport()
	inputs := deploymentConfigTestInputs()
	inputs.USNMode = "volume-source-v1"
	inputs.CustodyRoot = `C:\ProgramData\FI\custody`
	inputs.USNCaptureDir = `C:\ProgramData\FI\custody\volumes`
	inputs.SpoolDir = `C:\ProgramData\FI\custody\spool`
	inputs.StageDir = `C:\ProgramData\FI\custody\stage`
	inputs.StateDir = `C:\ProgramData\FI\custody\state`
	inputs.USNCaptureEvery = 250 * time.Millisecond
	inputs.USNProcessingEvery = time.Second
	inputs.USNCaptureMaxBytes = 32 << 30
	inputs.USNCaptureMinFreeBytes = 8 << 30
	inputs.USNObservationEvery = 2 * time.Second
	inputs.USNObservationMaxObjectsPerSegment = 1024

	// Test the file->parser->discovery readback, not the physical disk layout.
	// The real installer separately authenticates the native NTFS placement.
	contractOnly := func(config.Config) error { return nil }
	proposal, err := buildDeploymentConfigProposalWithIsolation(
		report, inputs, deploymentConfigSourceManual, "", "", contractOnly,
	)
	if err != nil {
		t.Fatalf("create approved FI source configuration: %v", err)
	}
	configPath, err := config.DefaultPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(configPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, proposal.Normalized, 0600); err != nil {
		t.Fatal(err)
	}

	observed := &Report{}
	discoverConfig(observed)
	if observed.Config.Presence != presencePresent ||
		observed.Config.USNMode != inputs.USNMode ||
		observed.Config.CustodyRoot != inputs.CustodyRoot ||
		observed.Config.USNCaptureDir != inputs.USNCaptureDir ||
		observed.Config.SpoolDir != inputs.SpoolDir ||
		observed.Config.StageDir != inputs.StageDir ||
		observed.Config.StateDir != inputs.StateDir {
		t.Fatalf("FI v1 Phase 2 rediscovery lost approved native custody authority: %+v", observed.Config)
	}
}
