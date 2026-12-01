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
)

func TestPlannedACLTargetsUseProposedConfigAndRetainedTrust(
	t *testing.T,
) {
	t.Parallel()

	// Plan against an isolated proposed spool, never an installed AdminBox FI
	// directory (which could be a junction or have protected access).
	spoolParent := t.TempDir()
	spoolDir := filepath.Join(spoolParent, "spool")

	report := Report{
		Config: ConfigState{
			Path:     `C:\ProgramData\FI\config\fi.conf`,
			Presence: presenceAbsent,
			SpoolDir: spoolDir,
			StageDir: `C:\ProgramData\FI\transport-v2-drain\stage`,
			StateDir: `C:\ProgramData\FI\state`,
		},

		Trust: TransportTrustState{
			TransportCRLPath: `C:\ProgramData\FI\pki\trust\fi-transport-ca.crl.pem`,
		},

		ReleaseTrust: ReleaseTrustState{
			Installed: ReleaseTrustDocumentState{
				Present: true,
			},
		},
	}

	targets :=
		plannedACLTargets(
			report,
		)

	got := make(
		map[string]string,
		len(targets),
	)

	for _, target := range targets {
		got[target.Label] =
			filepath.Clean(
				target.Path,
			)
	}

	want := map[string]string{
		"FI config directory": filepath.Clean(
			`C:\ProgramData\FI\config`,
		),

		"FI program directory": filepath.Clean(
			`C:\Program Files\FI`,
		),

		"FI state directory": filepath.Clean(
			`C:\ProgramData\FI\state`,
		),

		"FI spool directory": filepath.Clean(
			spoolDir,
		),

		"FI active spool parent directory": filepath.Clean(
			spoolParent,
		),

		"FI raw generation directory": filepath.Clean(
			filepath.Join(spoolParent, "generation-raw"),
		),

		"FI collector work directory": filepath.Clean(
			filepath.Join(spoolParent, ".fi-spool-collector-work"),
		),

		"FI stage directory": filepath.Clean(
			`C:\ProgramData\FI\transport-v2-drain\stage`,
		),

		"FI PKI trust directory": filepath.Clean(
			`C:\ProgramData\FI\pki\trust`,
		),

		"FI CRL activation directory": filepath.Clean(
			`C:\ProgramData\FI\pki\crl`,
		),

		"FI CRL active file": filepath.Clean(
			`C:\ProgramData\FI\pki\crl\fi-transport-ca.crl.pem`,
		),

		"FI CRL refresher executable file": filepath.Clean(
			`C:\Program Files\FI\fi-crl-refresher.exe`,
		),

		"FI CRL refresher journal directory": filepath.Clean(
			`C:\ProgramData\FI\crl-refresh`,
		),

		"FI CRL refresher journal file": filepath.Clean(
			`C:\ProgramData\FI\crl-refresh\crl-refresh.jsonl`,
		),

		"FI CRL refresher trust config file": filepath.Clean(
			`C:\ProgramData\FI\config\fi-transport-trust.conf`,
		),

		"FI release trust directory": filepath.Clean(
			installedReleaseTrustRoot,
		),
	}

	if len(got) != len(want) {
		t.Fatalf(
			"ACL target count=%d want=%d got=%v",
			len(got),
			len(want),
			got,
		)
	}

	for label, expected := range want {
		observed, found :=
			got[label]

		if !found {
			t.Fatalf(
				"missing ACL target %q",
				label,
			)
		}

		if !strings.EqualFold(
			observed,
			expected,
		) {
			t.Fatalf(
				"%s path=%q want=%q",
				label,
				observed,
				expected,
			)
		}
	}
}

func TestDesiredACLAccountsDoNotDependOnSCMServicePresence(
	t *testing.T,
) {
	t.Parallel()

	report := Report{
		Host: HostState{
			Computer: "AdminBox",
		},

		Join: DomainJoinState{
			Name: "ISS",
		},

		Services: []ServiceState{
			{
				Name:     "FICollector",
				Presence: presenceAbsent,
			},
			{
				Name:     "FIUSNReader",
				Presence: presenceAbsent,
			},
			{
				Name:     "FIObjReader",
				Presence: presenceAbsent,
			},
			{
				Name:     "FISender",
				Presence: presenceAbsent,
			},
		},
	}

	collector, crlRefresher, usnReader, objReader, err :=
		desiredACLAccounts(
			report,
		)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.EqualFold(
		collector,
		`ISS\gFI-ADMINBOX$`,
	) {
		t.Fatalf(
			"collector/sender=%q want=%q",
			collector,
			`ISS\gFI-ADMINBOX$`,
		)
	}

	if !strings.EqualFold(
		crlRefresher,
		`ISS\gFI-CRL-ADMINBOX$`,
	) {
		t.Fatalf(
			"crl refresher=%q want=%q",
			crlRefresher,
			`ISS\gFI-CRL-ADMINBOX$`,
		)
	}

	if !strings.EqualFold(
		usnReader,
		`ISS\gFI-USN-ADMINBOX$`,
	) {
		t.Fatalf(
			"USN reader=%q want=%q",
			usnReader,
			`ISS\gFI-USN-ADMINBOX$`,
		)
	}

	if !strings.EqualFold(
		objReader,
		`ISS\gFI-OBJ-ADMINBOX$`,
	) {
		t.Fatalf(
			"object reader=%q want=%q",
			objReader,
			`ISS\gFI-OBJ-ADMINBOX$`,
		)
	}
}

func TestPlannedACLTargetsVolumeSourceCustodyDiscovery(t *testing.T) {
	t.Parallel()

	captureDir := `C:\ProgramData\FI\usn-capture`
	for _, tc := range []struct {
		name string
		mode string
		want bool
	}{
		{name: "volume source", mode: "volume-source-v1", want: true},
		{name: "legacy", mode: "legacy", want: false},
		{name: "unspecified", mode: "", want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := Report{Config: ConfigState{
				Path:          `C:\ProgramData\FI\config\fi.conf`,
				SpoolDir:      `C:\ProgramData\FI\spool`,
				StageDir:      `C:\ProgramData\FI\transport-v2-drain\stage`,
				StateDir:      `C:\ProgramData\FI\state`,
				USNMode:       tc.mode,
				USNCaptureDir: captureDir,
			}}

			var count int
			for _, target := range plannedACLTargets(report) {
				if target.Label != "FI USN capture directory" {
					continue
				}
				count++
				if !strings.EqualFold(filepath.Clean(target.Path), filepath.Clean(captureDir)) {
					t.Fatalf("custody discovery path=%q want=%q", target.Path, captureDir)
				}
			}

			if tc.want && count != 1 {
				t.Fatalf("volume source custody ACL targets=%d want=1", count)
			}
			if !tc.want && count != 0 {
				t.Fatalf("non-volume custody ACL targets=%d want=0", count)
			}
		})
	}
}

func TestUSNCaptureACLAbsentDuringFreshInstallIsRepairable(t *testing.T) {
	t.Parallel()

	if !aclTargetAbsenceRepairable("FI USN capture directory") {
		t.Fatal("new volume-source custody root must be repairable before config installation")
	}
	if got := aclDiscoveryFailureStatus("FI USN capture directory", os.ErrNotExist); got != checkInfo {
		t.Fatalf("missing source custody root discovery status=%q want=%q", got, checkInfo)
	}
}
