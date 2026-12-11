// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package install

import (
	"crypto/tls"
	"crypto/x509"
	"context"
	"errors"
	"net"
	"os"

	"golang.org/x/sys/windows"
	"math/big"
	"strings"
	"testing"
)

func TestReceiverPendingPlanInputIsTransient(t *testing.T) {
	t.Parallel()

	inputs := PlanInputs{
		ReceiverPending: true,
	}
	if !inputs.ConfigEmpty() {
		t.Fatal("receiver-pending state unexpectedly became deployment configuration")
	}
	if !inputs.Empty() {
		t.Fatal("receiver-pending state unexpectedly made otherwise empty plan input persistent")
	}
}

func TestReceiverPendingDoesNotSuppressSCMOrRuntimeRepairs(t *testing.T){
    plan:=InstallPlan{Actions:[]PlanAction{
       {Action:planActionReconcile,Authority:"SCM",Target:"FISender",Detail:"Automatic"},
       {Action:planActionReconcile,Authority:"RUNTIME",Target:"FISender",Detail:"Running"},
    }}
    normalized:=NormalizeReceiverPendingPlan(plan)
    for i,action:=range normalized.Actions{
        if action!=plan.Actions[i]{t.Fatalf("receiver pending suppressed FI service action: %+v",action)}
    }
}
func TestRequiresReceiverActivation(t *testing.T) {
	t.Parallel()

	if RequiresReceiverActivation(InstallPlan{}) {
		t.Fatal("empty plan unexpectedly requires receiver activation")
	}
	plan := InstallPlan{
		Actions: []PlanAction{
			{
				Action:    planActionReconcile,
				Authority: "SCM",
				Target:    "FISender",
			},
		},
	}
	if !RequiresReceiverActivation(plan) {
		t.Fatal("FISender SCM mutation did not require receiver activation")
	}
}

func TestReceiverActivationCertificateIsRevoked(t *testing.T) {
	t.Parallel()

	certificate := &x509.Certificate{
		SerialNumber: big.NewInt(42),
	}
	crl := &x509.RevocationList{
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: big.NewInt(42)},
		},
	}
	if !receiverActivationCertificateIsRevoked(certificate, crl) {
		t.Fatal("matching CRL serial was not detected")
	}
}

func TestReceiverActivationTLSVersion(t *testing.T) {
	t.Parallel()

	if got := receiverActivationTLSVersion(tls.VersionTLS12); got != "TLS1.2" {
		t.Fatalf("TLS1.2=%q", got)
	}
	if got := receiverActivationTLSVersion(tls.VersionTLS13); got != "TLS1.3" {
		t.Fatalf("TLS1.3=%q", got)
	}
}

func TestReceiverPendingPlanConvertsAutomaticStoppedSender(
	t *testing.T,
) {
	t.Parallel()

	identities, err := DeriveDesiredFIIdentities(
		"ISS-FS-19",
		"ISS",
	)
	if err != nil {
		t.Fatal(err)
	}

	report := Report{
		Services: []ServiceState{
			{
				Account:        identities.CollectorSender.Account,
				BinaryPath:     `"C:\Program Files\FI\fi-collector.exe" -service`,
				ManagedAccount: "true",
				Name:           "FICollector",
				Presence:       presencePresent,
				SIDType:        "UNRESTRICTED",
				StartType:      "Automatic",
				State:          "Running",
			},
			{
				Account:        identities.USNReader.Account,
				BinaryPath:     `"C:\Program Files\FI\fi-usn-reader.exe"`,
				ManagedAccount: "true",
				Name:           "FIUSNReader",
				Presence:       presencePresent,
				SIDType:        "UNRESTRICTED",
				StartType:      "Automatic",
				State:          "Running",
			},
			{
				Account:        identities.ObjReader.Account,
				BinaryPath:     `"C:\Program Files\FI\fi-obj-reader.exe"`,
				ManagedAccount: "true",
				Name:           "FIObjReader",
				Presence:       presencePresent,
				SIDType:        "UNRESTRICTED",
				StartType:      "Automatic",
				State:          "Running",
			},
			{
				Account:        identities.CRLRefresher.Account,
				BinaryPath:     `"C:\Program Files\FI\fi-crl-refresher.exe"`,
				ManagedAccount: "true",
				Name:           "FICRLRefresher",
				Presence:       presencePresent,
				SIDType:        "NONE",
				StartType:      "Automatic",
				State:          "Running",
			},
			{
				Account:        identities.CollectorSender.Account,
				BinaryPath:     `"C:\Program Files\FI\fi-sender.exe"`,
				ManagedAccount: "true",
				Name:           "FISender",
				Presence:       presencePresent,
				SIDType:        "NONE",
				StartType:      "Automatic",
				State:          "Stopped",
			},
		},
	}

	plan := InstallPlan{}
	planServices(
		&plan,
		report,
		identities,
		nil,
		true,
	)

	var senderSCM *PlanAction
	var senderRuntime *PlanAction
	for index := range plan.Actions {
		action := &plan.Actions[index]
		if action.Target != "FISender" {
			continue
		}
		switch action.Authority {
		case "SCM":
			senderSCM = action
		case "RUNTIME":
			senderRuntime = action
		}
	}

	if senderSCM == nil ||
        senderSCM.Action != planActionNoChange {
		t.Fatalf(
			"receiver pending changed automatic FI sender SCM contract: %+v",
			senderSCM,
		)
	}

	if senderRuntime == nil ||
        senderRuntime.Action != planActionReconcile ||
        !strings.Contains(senderRuntime.Detail, "desired runtime state=Running") {
		t.Fatalf(
			"stopped FI sender was not planned to restart despite receiver pending: %+v",
			senderRuntime,
		)
	}
}

func TestReceiverActivationOfflineOnlyExplicitDialRefusal(t *testing.T) {
 t.Parallel()
 refusal:=&net.OpError{Op:"dial",Net:"tcp",Err:&os.SyscallError{Syscall:"connectex",Err:windows.WSAECONNREFUSED}}
 if err:=receiverActivationDialError("127.0.0.1:8443",refusal);!errors.Is(err,ErrReceiverActivationOffline)||!errors.Is(err,windows.WSAECONNREFUSED){
  t.Fatalf("explicit dial refusal did not retain both causes: %v",err)
 }
 for _,err:=range []error{
  &net.OpError{Op:"dial",Net:"tcp",Err:context.DeadlineExceeded},
  &net.OpError{Op:"dial",Net:"tcp",Err:&net.DNSError{Err:"no such host",Name:"receiver.invalid"}},
  &net.OpError{Op:"read",Net:"tcp",Err:windows.WSAECONNREFUSED},
  errors.New("certificate validation failed"),
  windows.WSAECONNREFUSED,
 }{
  if got:=receiverActivationDialError("127.0.0.1:8443",err);errors.Is(got,ErrReceiverActivationOffline)||!errors.Is(got,err){
   t.Fatalf("non-offline failure was misclassified: %v -> %v",err,got)
  }
 }
}
