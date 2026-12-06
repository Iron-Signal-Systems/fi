// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package install

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"
 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "golang.org/x/sys/windows"

	"golang.org/x/sys/windows/svc"
    "golang.org/x/sys/windows/svc/mgr"
)

const (
	approval2ServiceStabilityWindow       = 10 * time.Second
	approval2ServiceStabilityPollInterval = 250 * time.Millisecond
)

var approval2FIServiceStabilityOrder = []string{
	"FIUSNReader",
	"FIObjReader",
	"FICollector",
    "FIGovernedRootCollector",
	"FICRLRefresher",
    "FIRootConfigUpdater",
	"FISender",
}

// The legacy contract remains available only for its existing installed
// configuration; independent installation verifies every dedicated service.
func requiredFIServiceStabilityOrder(independent bool,four ...bool)[]string{
 order:=append([]string(nil),approval2FIServiceStabilityOrder...)
 if independent{
  order=append(order,"FIUSNEngine")
  if len(four)==1&&four[0]{order=append(order,"FISecurityEngine")}
 }
 return order
}

func requiredConfiguredFIServiceStabilityOrder(independent,four,bounded bool,five ...bool)[]string{
 order:=requiredFIServiceStabilityOrder(independent,four)
 if bounded{order=append([]string{boundedAuthorityName},order...)}
 if independent&&four&&bounded&&len(five)==1&&five[0]{order=append(order,"FIGovernedObservationEngine")}
 return order
}

func approval2ServiceStabilityRequired(
	plan InstallPlan,
) bool {
	for _, action := range plan.Actions {
		if !planActionMutates(
			action.Action,
		) {
			continue
		}

		switch action.Authority {
		case "PACKAGE", "SCM", "RUNTIME":
			return true
		}
	}

	return false
}

// VerifyFinalFIServiceStability is a mandatory, read-only final-acceptance
// gate. No install path may print FI INSTALLER RESULT: PASS if the actual
// service processes fail this entire post-convergence stability window.
// Unlike a planned desired state or a point-in-time discovery report, this
// checks SCM, automatic startup, PID identity and process image repeatedly.
func VerifyFinalFIServiceStability() error {
	return waitForFIServiceStability(approval2ServiceStabilityWindow)
}

var finalFIServiceImage = map[string]string{
    "FIUSNReader": `C:\Program Files\FI\fi-usn-reader.exe`,
    "FIObjReader": `C:\Program Files\FI\fi-obj-reader.exe`,
    "FICollector": `C:\Program Files\FI\fi-collector.exe`,
    "FIUSNEngine": `C:\Program Files\FI\fi-collector.exe`,
    boundedAuthorityName: `C:\Program Files\FI\fi-collector.exe`,
    "FISecurityEngine": `C:\Program Files\FI\fi-collector.exe`,
    "FIGovernedRootCollector": `C:\Program Files\FI\fi-governed-root-collector.exe`,
    "FIGovernedObservationEngine": `C:\Program Files\FI\fi-governed-observation-engine.exe`,
    "FICRLRefresher": `C:\Program Files\FI\fi-crl-refresher.exe`,
    "FIRootConfigUpdater": `C:\Program Files\FI\fi-root-config-updater.exe`,
    "FISender": `C:\Program Files\FI\fi-sender.exe`,
}

// This pure gate is exercised against stopped/misconfigured/stale-process
// states without relying on a live test server or altering its services.
func validateFinalFIServiceRuntimeSample(name string, status svc.Status, config mgr.Config, actualImage string, previousPID uint32) error {
    expected, ok := finalFIServiceImage[name]
    if !ok { return fmt.Errorf("unknown FI service in final acceptance: %s", name) }
    if status.State != svc.Running {
        return fmt.Errorf("FI service %s is not Running at final acceptance (state=%d)", name, status.State)
    }
    if config.StartType != mgr.StartAutomatic {
        return fmt.Errorf("FI service %s is not Automatic at final acceptance (start=%d)", name, config.StartType)
    }
    if status.ProcessId == 0 {
        return fmt.Errorf("FI service %s is Running without an actual process PID", name)
    }
    if previousPID != 0 && previousPID != status.ProcessId {
        return fmt.Errorf("FI service %s restarted during final acceptance: PID %d to %d", name, previousPID, status.ProcessId)
    }
    if !strings.EqualFold(filepath.Clean(actualImage), filepath.Clean(expected)) {
        return fmt.Errorf("FI service %s runs unexpected image %q; required %q", name, actualImage, expected)
    }
    return nil
}

func waitForFIServiceStability(
	window time.Duration,
) error {
	if window <= 0 {
		return fmt.Errorf(
			"FI service stability window must be positive; observed=%s",
			window,
		)
	}

	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf(
			"connect to service control manager for FI service stability: %w",
			err,
		)
	}
	defer manager.Disconnect()

	type openedService struct {
		name    string
		service *mgr.Service
	}

	opened := make(
		[]openedService,
		0,
		len(approval2FIServiceStabilityOrder),
	)
	defer func() {
		for _, current := range opened {
			current.service.Close()
		}
	}()

    installed,_,err:=config.LoadDefault()
    if err!=nil{return err}
    independent:=installed.Storage.Layout==config.IndependentStorageLayout
    order:=requiredConfiguredFIServiceStabilityOrder(independent,installed.ProducerResources.Configured(),installed.BoundedStorage.Configured(),installed.ProducerResources.FiveProducerConfigured())
    writers:=installed.Storage.IndependentWriters
    requiredSIDs:=map[string]string{"FICollector":writers.Server,"FIGovernedRootCollector":writers.Governed,"FIUSNEngine":writers.USN,"FISender":writers.Sender,"FISecurityEngine":writers.Security,"FIGovernedObservationEngine":writers.GovernedObservation}
	for _, name := range order {
		service, err := manager.OpenService(
			name,
		)
		if err != nil {
			return fmt.Errorf(
				"open FI service %s for stability verification: %w",
				name,
				err,
			)
		}
		opened = append(
			opened,
			openedService{
				name:    name,
				service: service,
			},
		)
	}

	verifiedPIDs := make(map[string]uint32, len(opened))
	check := func() error {
		for _, current := range opened {
			status, err := current.service.Query()
			if err != nil {
				return fmt.Errorf(
					"query FI service %s during stability verification: %w",
					current.name,
					err,
				)
			}

			if status.State != svc.Running || status.ProcessId == 0 {
                return fmt.Errorf("FI service %s was not Running with a valid PID during final stability window %s: state=%d pid=%d",current.name,window,status.State,status.ProcessId)
            }
            configuration, err := current.service.Config()
            if err != nil { return fmt.Errorf("query FI service %s startup configuration: %w",current.name,err) }
            image, err := runningProcessPathByID(status.ProcessId)
            if err != nil { return fmt.Errorf("prove FI service %s PID=%d executable: %w",current.name,status.ProcessId,err) }
            if err := validateFinalFIServiceRuntimeSample(current.name,status,configuration,image,verifiedPIDs[current.name]);err!=nil {
                return err
            }
            if installed.BoundedStorage.Configured(){
                if current.name==boundedAuthorityName{
                    if !strings.EqualFold(configuration.ServiceStartName,"LocalSystem")||len(configuration.Dependencies)!=0||configuration.SidType!=windows.SERVICE_SID_TYPE_UNRESTRICTED{return fmt.Errorf("FI storage authority SCM drift")}
                    if err:=verifyFinalIndependentProcessSID(status.ProcessId,"S-1-5-18");err!=nil{return err}
                }else if boundedWriterService(current.name)&&(!sameSCMDependencies(configuration.Dependencies,[]string{boundedAuthorityName})||configuration.SidType!=windows.SERVICE_SID_TYPE_UNRESTRICTED){return fmt.Errorf("FI bounded writer SCM drift: %s",current.name)}
            }
            if independent{
                if want,ok:=requiredSIDs[current.name];ok{
                    if err:=verifyFinalIndependentProcessSID(status.ProcessId,want);err!=nil{return fmt.Errorf("FI service %s: %w",current.name,err)}
                }
                for name,pid:=range verifiedPIDs{if name!=current.name&&pid==status.ProcessId{return fmt.Errorf("FI services %s and %s share PID %d",name,current.name,pid)}}
            }
            verifiedPIDs[current.name]=status.ProcessId
		}
		return nil
	}

	deadline := time.Now().Add(
		window,
	)

	for {
		if err := check(); err != nil {
			return err
		}

		remaining := time.Until(
			deadline,
		)
		if remaining <= 0 {
			return nil
		}

		delay := approval2ServiceStabilityPollInterval
		if remaining < delay {
			delay = remaining
		}
		time.Sleep(
			delay,
		)
	}
}

func approval2ManualStagingPermitted(name string,state svc.State,startType uint32)bool{
    // Unreleased FI has no staged/manual runtime: offline services fail.
    return false
}

func verifyFinalIndependentProcessSID(pid uint32,want string)error{
 if want==""{return fmt.Errorf("missing installed independent writer SID")}
 process,err:=windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION,false,pid)
 if err!=nil{return err}
 defer windows.CloseHandle(process)
 var token windows.Token
 if err:=windows.OpenProcessToken(process,windows.TOKEN_QUERY,&token);err!=nil{return err}
 defer token.Close()
 user,err:=token.GetTokenUser()
 if err!=nil{return err}
 if user.User.Sid.String()!=want{return fmt.Errorf("actual primary token SID differs from installed writer SID")}
 return nil
}
