// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
    "strings"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/config"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/process"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/servicediag"
    "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/usn"

	"golang.org/x/sys/windows/svc"
)

const windowsSenderServiceName = "FISender"

type fiSenderService struct {
	loadConfig func() (senderConfig, error)
	runRuntime func(context.Context, senderConfig) error
    runBounded func(context.Context,senderConfig,func())error
}

func newFISenderService() *fiSenderService {
	return &fiSenderService{
		loadConfig: parseSenderConfig,
		runRuntime: runSenderRuntimeOwned,
        runBounded:runBoundedSenderRuntimeReady,
	}
}

func runSenderRuntime(
	ctx context.Context,
	config senderConfig,
) error {
	if ctx == nil {
		return errors.New("context is required")
	}

	ownership, err := acquireAdmittedSenderOwnership(config)
	if err != nil {
		return fmt.Errorf(
			"acquire FI sender runtime ownership: %w",
			err,
		)
	}

	runtimeErr := runSenderRuntimeOwned(
		ctx,
		config,
	)

	closeErr := ownership.Close()
	if closeErr != nil {
		closeErr = fmt.Errorf(
			"release FI sender runtime ownership: %w",
			closeErr,
		)
	}

	return errors.Join(
		runtimeErr,
		closeErr,
	)
}

func runSenderRuntimeOwned(
	ctx context.Context,
	config senderConfig,
) error {
	if ctx == nil {
		return errors.New("context is required")
	}
    if config.BoundedCustody{return runBoundedSenderRuntimeOwned(ctx,config)}
    if config.IndependentCustody{return runIndependentSenderRuntimeOwned(ctx,config)}
    if requiresLegacyNativeSenderGate(config){
        if err:=verifyFirstReleaseSenderRuntimeAdmission(config);err!=nil{
            return fmt.Errorf("FI v1 sender startup blocked: %w",err)
        }
    }

    // The sender publishes only signed spool evidence, never raw NTFS
    // queues. The native collector independently verifies live FILE_ID,
    // protected DACL and journal continuity before making that evidence.
	if config.SpoolDir != "" {
		return runSenderQueue(
			ctx,
			config,
		)
	}

	attemptContext, cancel := context.WithTimeout(
		ctx,
		config.Timeout,
	)
	defer cancel()

	result, err := runSender(
		attemptContext,
		config,
	)
	printSenderResult(result)

	return err
}

// FISender's second-process read-only authority check is not a replacement
// for signed spool/receiver/SoR acceptance. All must pass independently.
func requiresLegacyNativeSenderGate(cfg senderConfig)bool{
    return cfg.USNMode=="volume-source-v1"&&!cfg.IndependentCustody
}

func verifyFirstReleaseSenderRuntimeAdmission(cfg senderConfig)error{
    if cfg.USNMode!="volume-source-v1"||cfg.CustodyRoot==""||
        cfg.USNCaptureDir==""||cfg.SpoolDir==""||cfg.StageDir==""{
        return errors.New("FI v1 sender needs exact original native source and writer paths")
    }
    operational,_,err:=config.LoadDefault()
    if err!=nil{return err}
    if operational.Collector.USNMode!="volume-source-v1"||
        !strings.EqualFold(cfg.CustodyRoot,operational.Storage.CustodyRoot)||
        !strings.EqualFold(cfg.USNCaptureDir,operational.Storage.USNCaptureDir)||
        !strings.EqualFold(cfg.SpoolDir,operational.Storage.SpoolDir)||
        !strings.EqualFold(cfg.StageDir,operational.Storage.StageDir){
        return errors.New("FI sender's native source configuration differs from installed operational authority")
    }
    custodyGUID,err:=usn.VerifyFirstReleaseCustodyWriterVolume(operational)
    if err!=nil{return err}
    return usncapture.VerifyFirstReleaseNativeSenderReady(cfg.USNCaptureDir,custodyGUID)
}

func runWindowsSenderServiceIfNeeded() (bool, error) {
	isService, err := svc.IsWindowsService()
	if err != nil {
		return false, fmt.Errorf(
			"detect FI sender Windows service context: %w",
			err,
		)
	}

	if !isService {
		return false, nil
	}

	if err := svc.Run(
		windowsSenderServiceName,
		newFISenderService(),
	); err != nil {
		return true, fmt.Errorf(
			"run FI sender Windows service: %w",
			err,
		)
	}

	return true, nil
}

func (service *fiSenderService) Execute(
	_ []string,
	requests <-chan svc.ChangeRequest,
	statuses chan<- svc.Status,
) (bool, uint32) {
	statuses <- svc.Status{State: svc.StartPending}

	if service == nil ||
		service.loadConfig == nil ||
		service.runRuntime == nil {
		return false, 1
	}

	config, err := service.loadConfig()
	if err != nil {
        _ = servicediag.ReportFailure(windowsSenderServiceName,fmt.Sprintf("load sender configuration: %v",err))
		return false, 1
	}

    if err:=process.InstallConfiguredServiceCPUJob(config.MaxCPUPercent);err!=nil{
        _=servicediag.ReportFailure(windowsSenderServiceName,fmt.Sprintf("sender CPU policy: %v",err))
        return false,1
    }
	ownership, err := acquireAdmittedSenderOwnership(config)
	if err != nil {
        _ = servicediag.ReportFailure(windowsSenderServiceName,fmt.Sprintf("acquire sender runtime ownership: %v",err))
		return false, 1
	}

	finish := func(runtimeErr error) (bool, uint32) {
		closeErr := ownership.Close()
        if closeErr!=nil{_ = reportSenderTerminalError(config,fmt.Errorf("release sender runtime ownership: %w",closeErr))}

		if runtimeErr != nil ||
			closeErr != nil {
			return false, 1
		}

		return false, 0
	}

	ctx, cancel := context.WithCancel(
		context.Background(),
	)
	defer cancel()
    if config.BoundedCustody{
        if service.runBounded==nil{return finish(errors.New("FI bounded sender execution unavailable"))}
        err:=executeBoundedSenderLifecycle(ctx,cancel,requests,statuses,func(ctx context.Context,ready func())error{return service.runBounded(ctx,config,ready)})
        if err!=nil{err=errors.Join(err,reportSenderTerminalError(config,err))}
        return finish(err)
    }
    if requiresLegacyNativeSenderGate(config){
        stopped,err:=awaitFirstReleaseSenderNativeReady(
            ctx,config,requests,statuses,
            verifyFirstReleaseSenderRuntimeAdmission,
            2*time.Second,90*time.Second,
        )
        if stopped{return finish(nil)}
        if err!=nil{
            if persistErr:=persistSenderRuntimeError(err);persistErr!=nil{
                err=errors.Join(err,persistErr)
            }
            return finish(err)
        }
    }

	done := make(chan error, 1)

	go func() {
		done <- service.runRuntime(
			ctx,
			config,
		)
	}()

	running := svc.Status{
		State:   svc.Running,
		Accepts: svc.AcceptStop | svc.AcceptShutdown,
	}
	statuses <- running

	for {
		select {
		case err := <-done:
			statuses <- svc.Status{
				State: svc.StopPending,
			}

			if err == nil {
				err = errors.New(
					"FI sender runtime exited unexpectedly",
				)
			}

			if persistErr := reportSenderTerminalError(config,err); persistErr != nil {
				err = errors.Join(
					err,
					fmt.Errorf(
						"persist FI sender terminal runtime error: %w",
						persistErr,
					),
				)
			}

			return finish(err)

		case request, ok := <-requests:
			if !ok {
				statuses <- svc.Status{
					State: svc.StopPending,
				}

				cancel()

				return finish(<-done)
			}

			switch request.Cmd {
			case svc.Interrogate:
				statuses <- running

			case svc.Stop, svc.Shutdown:
				statuses <- svc.Status{
					State: svc.StopPending,
				}

				cancel()

				return finish(<-done)
			}
		}
	}
}
