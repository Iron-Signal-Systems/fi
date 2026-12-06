// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const scmFixturePrefix = "ISS-FI-RecoveryFixture-"
var scmFixtureService = flag.String("fi-native-scm-fixture", "", "disposable native SCM test service name")

type scmFixtureHandler struct{}

func (scmFixtureHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop}
	for req := range requests {
		switch req.Cmd {
		case svc.Interrogate:
			status <- req.CurrentStatus
		case svc.Stop:
			status <- svc.Status{State: svc.StopPending}
			return false, 0
		}
	}
	return false, 0
}

func TestNativeSCMFixtureServiceHelper(t *testing.T) {
	if *scmFixtureService == "" {
		return
	}
	if !strings.HasPrefix(*scmFixtureService, scmFixturePrefix) {
		t.Fatal("refusing nonfixture service name")
	}
	if err := svc.Run(*scmFixtureService, scmFixtureHandler{}); err != nil {
		t.Fatal(err)
	}
}

// Explicitly enabled only on a disposable elevated Windows test host.
// No installed FI service name, service configuration or recovery mutex
// is ever opened or changed by this fixture.
func TestNativeTargetedSCMRecovery(t *testing.T) {
	if os.Getenv("FI_TEST_NATIVE_SCM") != "1" {
		t.Skip("requires explicitly authorized disposable Windows SCM fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	m, err := mgr.Connect()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Disconnect()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	services := map[string]*mgr.Service{}
	roles := []string{"fixture-authority", "fixture-peer", "FIUSNEngine", "FISender"}
	prefix := fmt.Sprintf("%s%d-%d-", scmFixturePrefix, os.Getpid(), time.Now().UnixNano())
	// Register cleanup immediately after each successful create. Never
	// delete a service discovered by name or inherited from another run.
	defer func() {
		for i := len(roles)-1; i >= 0; i-- {
			role := roles[i]
			s := services[role]
			if s == nil {
				continue
			}
			state, err := serviceStatus(names[role])
			if err == nil && state.CurrentState != windows.SERVICE_STOPPED {
				_, _ = s.Control(svc.Stop)
				deadline := time.Now().Add(15*time.Second)
				for time.Now().Before(deadline) {
					state, err = serviceStatus(names[role])
					if err != nil || state.CurrentState == windows.SERVICE_STOPPED {
						break
					}
					time.Sleep(100*time.Millisecond)
				}
			}
			if err := s.Delete(); err != nil {
				t.Errorf("delete fixture %s: %v", names[role], err)
			}
			if err := s.Close(); err != nil {
				t.Errorf("close fixture %s: %v", names[role], err)
			}
		}
	}()
	for i, role := range roles {
		name := fmt.Sprintf("%s%d", prefix, i)
		s, err := m.CreateService(name, exe, mgr.Config{
			ServiceType: windows.SERVICE_WIN32_OWN_PROCESS,
			StartType: mgr.StartManual,
			DisplayName: name,
		}, "-test.run=^TestNativeSCMFixtureServiceHelper$", "-fi-native-scm-fixture="+name)
		if err != nil {
			t.Fatalf("create disposable service %s: %v", role, err)
		}
		names[role], services[role] = name, s
	}
	status := func(role string) (windows.SERVICE_STATUS_PROCESS, error) {
		name, ok := names[role]
		if !ok {
			return windows.SERVICE_STATUS_PROCESS{}, errors.New("unknown fixture role")
		}
		return serviceStatus(name)
	}
	pid := func(role string) uint32 {
		t.Helper()
		s, err := status(role)
		if err != nil || s.CurrentState != windows.SERVICE_RUNNING || s.ProcessId == 0 {
			t.Fatalf("%s not running: %+v %v", role, s, err)
		}
		return s.ProcessId
	}
	ops := nativeTargetedWriterOps(ctx, services, status, func() error {
		s, err := status("fixture-authority")
		if err != nil {
			return err
		}
		if s.CurrentState != windows.SERVICE_RUNNING || s.ProcessId == 0 {
			return errors.New("fixture authority not running")
		}
		return nil
	})
	for _, role := range roles {
		if err := ops.start(role); err != nil {
			t.Fatalf("start %s: %v", role, err)
		}
	}
	authorityPID, peerPID := pid("fixture-authority"), pid("fixture-peer")
	checkPeers := func() {
		t.Helper()
		if pid("fixture-authority") != authorityPID || pid("fixture-peer") != peerPID {
			t.Fatal("unrelated service process changed")
		}
	}
	// Independently pin original processes to verify actual termination at
	// the recovery callback, not merely that SCM has cleared its PID.
	pins := map[string]windows.Handle{}
	for _, role := range []string{"FIUSNEngine", "FISender"} {
		h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid(role))
		if err != nil {
			t.Fatal(err)
		}
		pins[role] = h
		defer windows.CloseHandle(h)
	}
	if err := runTargetedWriterSequence(ctx, "FIUSNEngine", ops, func(verify func() error) error {
		if err := verify(); err != nil {
			return err
		}
		for role, h := range pins {
			state, err := windows.WaitForSingleObject(h, 0)
			if err != nil || state != windows.WAIT_OBJECT_0 {
				return fmt.Errorf("%s original process still alive: %d %v", role, state, err)
			}
		}
		checkPeers()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	_ = pid("FIUSNEngine")
	_ = pid("FISender")
	checkPeers()

	// Preserve an administrative stop rather than auto-start the sender.
	if err := ops.stop("FISender"); err != nil {
		t.Fatal(err)
	}
	if err := runTargetedWriterSequence(ctx, "FIUSNEngine", ops, func(verify func() error) error { return verify() }); err != nil {
		t.Fatal(err)
	}
	s, err := status("FISender")
	if err != nil || s.CurrentState != windows.SERVICE_STOPPED || s.ProcessId != 0 {
		t.Fatalf("previously stopped sender resumed: %+v %v", s, err)
	}
	if err := ops.start("FISender"); err != nil {
		t.Fatal(err)
	}

	// Failed reconciliation must not restart either affected service.
	failure := errors.New("fixture reconciliation rejected")
	err = runTargetedWriterSequence(ctx, "FIUSNEngine", ops, func(verify func() error) error {
		if err := verify(); err != nil {
			return err
		}
		return failure
	})
	if !errors.Is(err, failure) {
		t.Fatalf("expected rejected reconciliation: %v", err)
	}
	for _, role := range []string{"FIUSNEngine", "FISender"} {
		s, err := status(role)
		if err != nil || s.CurrentState != windows.SERVICE_STOPPED || s.ProcessId != 0 {
			t.Fatalf("%s resumed after failure: %+v %v", role, s, err)
		}
	}
	checkPeers()
}
