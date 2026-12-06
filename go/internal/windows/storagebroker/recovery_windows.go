// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//go:build windows

package storagebroker

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"time"
    "github.com/Iron-Signal-Systems/fi/go/internal/config"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// RecoverInstalledStorage performs an explicit operator-controlled
// reconciliation. Only SCM controls are issued; no custody files are
// deleted, no checkpoints reset, and no accounting authority is bypassed.
// A failure stops the sequence and reports the exact phase. In particular,
// no writer is started unless the authority has completed reconciliation.
func RecoverInstalledStorage(ctx context.Context, report func(string,string)) error {
	if ctx == nil || report == nil { return errors.New("invalid storage recovery request") }
	name, err := windows.UTF16PtrFromString(`Global\ISS-FI-Storage-Recovery`)
	if err != nil { return err }
	lock, err := windows.CreateMutex(nil, false, name)
	if err != nil { return err }
	defer windows.CloseHandle(lock)
	// Windows mutex ownership is thread-affine.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	result, err := windows.WaitForSingleObject(lock, 0)
	if err != nil { return err }
	if result != windows.WAIT_OBJECT_0 && result != windows.WAIT_ABANDONED {
		return errors.New("another FI storage recovery is active")
	}
	defer windows.ReleaseMutex(lock)
	installed,_,err:=config.LoadDefault()
    if err!=nil{return err}
    if !installed.BoundedStorage.Configured(){return errors.New("FI storage recovery requires installed bounded storage")}
    five:=installed.ProducerResources.FiveProducerConfigured()
    roles:=append([]string(nil),storageWriterRoles[:]...)
    if five{roles=append(roles,observationWriterRole)}
    if err := verifyInstalledStorageSCMRoles(roles); err != nil { return err }
	m, err := mgr.Connect()
	if err != nil { return err }
	defer m.Disconnect()
	services := map[string]*mgr.Service{}
	for _, role := range append([]string{AuthorityServiceName}, roles...) {
		service, err := m.OpenService(role)
		if err != nil { return fmt.Errorf("open %s: %w", role, err) }
		defer service.Close()
		services[role] = service
	}
	// Preflight all service states before changing any of them.
	for role, service := range services {
		status, err := service.Query()
		if err != nil { return fmt.Errorf("query %s: %w", role, err) }
		if status.State != svc.Running && status.State != svc.Stopped {
			return fmt.Errorf("%s has pending SCM state %d", role, status.State)
		}
	}
	wait := func(role string, target svc.State) error {
		for {
			if err := ctx.Err(); err != nil { return err }
			status, err := services[role].Query()
			if err != nil { return err }
			if status.State == target {
				if target != svc.Stopped { return nil }
				native, err := serviceStatus(role)
				if err != nil { return err }
				if native.CurrentState == windows.SERVICE_STOPPED && native.ProcessId == 0 { return nil }
			}
			if target == svc.Running && status.State == svc.Stopped {
				return fmt.Errorf("%s stopped before readiness (exit %d)", role, status.Win32ExitCode)
			}
			timer := time.NewTimer(250*time.Millisecond)
			select {
			case <-ctx.Done(): timer.Stop(); return ctx.Err()
			case <-timer.C:
			}
		}
	}
	stop := func(role string) error {
		if err := ctx.Err(); err != nil { return err }
		report("stop", role)
		status, err := services[role].Query()
		if err != nil { return err }
		if status.State != svc.Stopped {
			if _, err := services[role].Control(svc.Stop); err != nil { return err }
		}
		return wait(role, svc.Stopped)
	}
	start := func(role string) error {
		if err := ctx.Err(); err != nil { return err }
		report("start", role)
		if err := services[role].Start(); err != nil { return err }
		return wait(role, svc.Running)
	}
	if err := runStorageRecoverySequenceForInventory(stop, func() error { return requireStoppedWriterRoles(serviceStatus,roles) }, start,five); err != nil { return err }
	report("complete", AuthorityServiceName)
	return nil
}

func runStorageRecoverySequence(stop func(string) error, verifyStopped func() error, start func(string) error) error {
 return runStorageRecoverySequenceForInventory(stop,verifyStopped,start,false)
}
func runStorageRecoverySequenceForInventory(stop func(string)error,verifyStopped func()error,start func(string)error,five bool)error{
 stopOrder:=[]string{"FISender"}
 if five{stopOrder=append(stopOrder,observationWriterRole)}
 stopOrder=append(stopOrder,"FIGovernedRootCollector","FICollector","FIUSNEngine","FISecurityEngine")
 for _, role := range stopOrder {
		if err := stop(role); err != nil { return fmt.Errorf("stop %s: %w", role, err) }
	}
	if err := verifyStopped(); err != nil { return err }
	if err := stop(AuthorityServiceName); err != nil { return fmt.Errorf("stop authority: %w", err) }
	if err := start(AuthorityServiceName); err != nil { return fmt.Errorf("reconcile authority: %w", err) }
 startOrder:=[]string{"FICollector","FIUSNEngine","FISecurityEngine","FIGovernedRootCollector"}
 if five{startOrder=append(startOrder,observationWriterRole)}
 startOrder=append(startOrder,"FISender")
 for _, role := range startOrder {
		if err := start(role); err != nil { return fmt.Errorf("resume %s: %w", role, err) }
	}
	return nil
}
