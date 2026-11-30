// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package install

import "testing"

func trustConfigSemanticAliasTestReport(
	crlPath string,
) Report {
	return Report{
		Host: HostState{
			Computer: "AdminBox",
		},
		Join: DomainJoinState{
			Name: "ISS",
		},
		Trust: TransportTrustState{
			TransportCRLPath: crlPath,
		},
		Services: []ServiceState{
			{
				Account:  `ISS\gFI-ADMINBOX$`,
				Name:     "FICollector",
				Presence: presencePresent,
			},
			{
				Account:  `ISS\gFI-USN-ADMINBOX$`,
				Name:     "FIUSNReader",
				Presence: presencePresent,
			},
			{
				Account:  `ISS\gFI-OBJ-ADMINBOX$`,
				Name:     "FIObjReader",
				Presence: presencePresent,
			},
		},
		ACLs: []ACLState{
			{
				Label:     "FI transport trust config",
				Owner:     `BUILTIN\Administrators`,
				Path:      crlRefresherTrustConfigPath,
				Protected: true,
				Entries: []ACLEntry{
					{
						Account: `BUILTIN\Administrators`,
						Mask:    fileFullControlMask,
						Type:    "ALLOW",
					},
					{
						Account: `NT AUTHORITY\SYSTEM`,
						Mask:    fileFullControlMask,
						Type:    "ALLOW",
					},
					{
						Account: `ISS\gFI-ADMINBOX$`,
						Mask:    fileReadExecuteMask,
						Type:    "ALLOW",
					},
					{
						Account: `ISS\gFI-USN-ADMINBOX$`,
						Mask:    fileReadExecuteMask,
						Type:    "ALLOW",
					},
					{
						Account: `ISS\gFI-OBJ-ADMINBOX$`,
						Mask:    fileReadExecuteMask,
						Type:    "ALLOW",
					},
					{
						Account: `ISS\gFI-CRL-ADMINBOX$`,
						Mask:    fileReadExecuteMask,
						Type:    "ALLOW",
					},
				},
			},
		},
	}
}

func TestActiveCRLTrustConfigDiscoveryAddsSemanticAliasBeforeEvaluation(
	t *testing.T,
) {
	t.Parallel()

	report :=
		trustConfigSemanticAliasTestReport(
			approval1TransportCRLDestination,
		)

	supplementActiveCRLRefresherTrustConfigACLDiscovery(
		&report,
	)

	alias, found :=
		aclByLabel(
			&report,
			"FI CRL refresher trust config file",
		)
	if !found {
		t.Fatal(
			"active CRL namespace did not create trust-config semantic ACL alias",
		)
	}

	if alias.Path !=
		crlRefresherTrustConfigPath {
		t.Fatalf(
			"alias path=%q want=%q",
			alias.Path,
			crlRefresherTrustConfigPath,
		)
	}

	evaluateDesiredACLContracts(
		&report,
	)

	check, found :=
		findCheck(
			report,
			"FI CRL refresher trust config file desired ACL contract",
		)
	if !found {
		t.Fatal(
			"active CRL trust-config semantic contract was not evaluated",
		)
	}

	if check.Status !=
		checkPass {
		t.Fatalf(
			"active CRL trust-config contract status=%q detail=%q want=%q",
			check.Status,
			check.Detail,
			checkPass,
		)
	}
}

func TestRetainedCRLTrustConfigDiscoveryDoesNotAddSemanticAlias(
	t *testing.T,
) {
	t.Parallel()

	report :=
		trustConfigSemanticAliasTestReport(
			`C:\ProgramData\FI\pki\trust\fi-transport-ca.crl.pem`,
		)

	supplementActiveCRLRefresherTrustConfigACLDiscovery(
		&report,
	)

	if _, found :=
		aclByLabel(
			&report,
			"FI CRL refresher trust config file",
		); found {
		t.Fatal(
			"retained CRL namespace must not create the active CRL trust-config semantic ACL alias",
		)
	}

	if len(report.ACLs) != 1 {
		t.Fatalf(
			"retained CRL ACL state count=%d want=1",
			len(report.ACLs),
		)
	}
}

func TestActiveCRLDirectoryNeverGetsLegacyPKIReadOnlyACLContract(t *testing.T){
	report:=trustConfigSemanticAliasTestReport(approval1TransportCRLDestination)
	if target,ok:=legacyPKITrustACLTarget(report);ok{
		t.Fatalf("canonical CRL activation incorrectly classified as legacy PKI trust: %+v",target)
	}
	for _,target:=range plannedACLTargets(report){
		if target.Label=="FI PKI trust directory"{
			t.Fatal("planning would overwrite CRL refresher writable directory with read-only ACL")
		}
	}
	// The real active CRL directory must still be independently checked
	// by the exact CRL-refresher least-privilege discovery contract.
	found:=false
	for _,target:=range plannedACLTargets(report){
		if target.Label=="FI CRL activation directory"{
			if target.Path!=crlRefresherActivationDirectory{t.Fatal("active CRL target changed")}
			found=true
		}
	}
	if !found{t.Fatal("canonical CRL activation ACL contract omitted")}
}

func TestRetainedNoncanonicalPKIDirectoryKeepsStrictLegacyACLContract(t *testing.T){
	report:=trustConfigSemanticAliasTestReport(
		`C:\ProgramData\FI\pki\retained\fi-transport-ca.crl.pem`)
	target,ok:=legacyPKITrustACLTarget(report)
	if !ok||target.Label!="FI PKI trust directory"||
		target.Path!=`C:\ProgramData\FI\pki\retained` {
		t.Fatalf("retained noncanonical PKI trust root skipped: %+v enabled=%t",target,ok)
	}
	matches:=0
	for _,candidate:=range plannedACLTargets(report){
		if candidate.Label=="FI PKI trust directory"{
			matches++
			if candidate.Path!=target.Path{t.Fatal("retained PKI path mismatch")}
		}
	}
	if matches!=1{t.Fatalf("legacy trust root planned %d times",matches)}
}
