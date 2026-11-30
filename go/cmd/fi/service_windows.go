// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Iron-Signal-Systems/fi/go/internal/config"
	"github.com/Iron-Signal-Systems/fi/go/internal/spool"
	"github.com/Iron-Signal-Systems/fi/go/internal/windows/runtimeowner"
	"golang.org/x/sys/windows/svc"
)

const (
	windowsServiceName        = "FICollector"
	serviceRuntimeVersion     = "fi-service-runtime/0.1"
	serviceRuntimeLogName     = "service-runtime.jsonl"
	serviceTimestampLayout    = "2006-01-02T15:04:05.000000000Z"
	serviceOutcomeComplete    = "Complete"
	serviceOutcomePartial     = "Partial"
	serviceOutcomeFailed      = "Failed"
	serviceOutcomeInterrupted = "Interrupted"
)

type serviceRuntimeRecord struct {
	Version                    string `json:"version"`
	RecordKind                 string `json:"record_kind"`
	ObservedAt                 string `json:"observed_at"`
	CollectionInterval         string `json:"collection_interval,omitempty"`
	USNInterval                string `json:"usn_interval,omitempty"`
	SecurityInterval           string `json:"security_interval,omitempty"`
	SupportingRefreshInterval  string `json:"supporting_refresh_interval,omitempty"`
	Outcome                    string `json:"outcome,omitempty"`
	ScopeID                    string `json:"scope_id,omitempty"`
	CapturedBatches            int    `json:"captured_batches,omitempty"`
    RawJournalReadWindows     int    `json:"raw_journal_read_windows,omitempty"`
    DeferredFIOnlyWindows     int    `json:"deferred_fi_only_windows,omitempty"`
    VolatileNextUSN           string `json:"volatile_next_usn,omitempty"`
	CaptureNextUSN             string `json:"capture_next_usn,omitempty"`
	ProcessedNextUSN           string `json:"processed_next_usn,omitempty"`
	CaptureQueueBytes          uint64 `json:"capture_queue_bytes,omitempty"`
	JournalFirstUSN            string `json:"journal_first_usn,omitempty"`
	JournalNextUSN             string `json:"journal_next_usn,omitempty"`
	SecurityCoverageStatus     string `json:"security_coverage_status,omitempty"`
	ConfiguredRoots            int    `json:"configured_roots,omitempty"`
	CompletedRoots             int    `json:"completed_roots,omitempty"`
	PartialRoots               int    `json:"partial_roots,omitempty"`
	SkippedRoots               int    `json:"skipped_roots,omitempty"`
	FailedRoots                int    `json:"failed_roots,omitempty"`
	SupportingRefreshStatus    string `json:"supporting_refresh_status,omitempty"`
	SecurityReadWindows        int    `json:"security_read_windows,omitempty"`
	SecuritySourceMatches      int    `json:"security_source_matching_events,omitempty"`
	SecuritySelectedEvents     int    `json:"security_selected_events,omitempty"`
	SecurityIgnoredEvents      int    `json:"security_ignored_events,omitempty"`
	SecurityVerifiedBatches    int    `json:"security_verified_batches,omitempty"`
	SecurityCheckpointAdvanced bool   `json:"security_checkpoint_advanced,omitempty"`
	SecurityCheckpointRebased  bool   `json:"security_checkpoint_reinitialized,omitempty"`
	SecurityContinuityGap      bool   `json:"security_continuity_gap,omitempty"`
	SecurityMoreAvailable      bool   `json:"security_more_available,omitempty"`
	Error                      string `json:"error,omitempty"`
	StartupStage               string `json:"startup_stage,omitempty"`
}

type serviceStartupRecoveryFunc func() error
type serviceCollectorFunc func(context.Context) (configuredRunSummary, error)
type serviceSupportingRefreshFunc func(context.Context) (supportingSourceRefreshSummary, error)
type serviceAppendRecordFunc func(serviceRuntimeRecord) error

type fiWindowsService struct {
	operationalSnapshot       serviceOperationalSnapshot
	collectionInterval        time.Duration
	usnInterval               time.Duration
	securityInterval          time.Duration
	supportingRefreshInterval time.Duration
}

func parseServiceInterval(name string, value string) (time.Duration, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, fmt.Errorf("%s is required", name)
	}

	interval, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("parse %s: %w", name, err)
	}
	if interval <= 0 {
		return 0, fmt.Errorf("%s must be greater than zero", name)
	}
	return interval, nil
}

func runWindowsService(
	operationalSnapshot serviceOperationalSnapshot,
	collectionInterval time.Duration,
	supportingRefreshInterval time.Duration,
) error {
    // FI v1 native startup remains subject to the exclusive source
    // supervisor and live proof before SCM may advertise Running.
	if collectionInterval <= 0 {
		return errors.New("service collection interval must be greater than zero")
	}
	if supportingRefreshInterval <= 0 {
		return errors.New("service supporting-refresh interval must be greater than zero")
	}

	usnInterval, err := resolveServiceUSNInterval(operationalSnapshot.USNInterval)
	if err != nil {
		return err
	}
	securityInterval, err := resolveServiceWindowsSecurityInterval(operationalSnapshot.WindowsSecurityInterval)
	if err != nil {
		return err
	}

	return svc.Run(
		windowsServiceName,
		&fiWindowsService{
			operationalSnapshot:       operationalSnapshot,
			collectionInterval:        collectionInterval,
			usnInterval:               usnInterval,
			securityInterval:          securityInterval,
			supportingRefreshInterval: supportingRefreshInterval,
		},
	)
}

func (service *fiWindowsService) Execute(
	_ []string,
	requests <-chan svc.ChangeRequest,
	statuses chan<- svc.Status,
) (bool, uint32) {
	// Windows SCM must observe bounded startup progress while immutable USN
	// custody is being verified. Never claim Running before native readiness.
	const startupWaitHintMS uint32 = 30000
	statuses <- svc.Status{State: svc.StartPending, CheckPoint: 1, WaitHint: startupWaitHintMS}
	// Startup recovery must finish before any independently scheduled writer is
	// allowed to publish. After this boundary, each worker owns its own source
	// checkpoint and the shared spool publication boundary arbitrates publishing.
	if err := recoverServiceSpoolPublications(); err != nil {
		recordFICollectorStartupFailure(
			service.operationalSnapshot.StateDir, "spool-recovery", err,
		)
		return false, 1
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	rootDone:=make(chan error,1)
    sourceDone:=make(chan error,1)
    securityDone:=make(chan error,1)
    // Source setup is a short, original USN cursor operation; never scan or
    // hash a governed tree inside the FICollector service startup path.
    sourceReady:=make(chan struct{})
    if service.operationalSnapshot.USNMode!="volume-source-v1"{
        close(sourceReady)
    }

	// Publish ServiceStarted before the Security worker can report Ready.
	// The root worker owns that record; this barrier closes only after its
	// append is durable, preventing a false startup ordering failure.
	serviceStarted := make(chan struct{})
	var serviceStartedOnce sync.Once
	appendRecord := func(record serviceRuntimeRecord) error {
		if err := appendServiceRuntimeRecordAt(
			service.operationalSnapshot.StateDir,
			record,
		); err != nil {
			return err
		}
		if record.RecordKind == "ServiceStarted" {
			serviceStartedOnce.Do(func() { close(serviceStarted) })
		}
		return nil
	}

	go func() {
        select{
        case <-sourceReady:
        case <-ctx.Done():rootDone<-nil;return
        }
		rootDone <- runServiceLoop(
			ctx,
			service.collectionInterval,
			service.supportingRefreshInterval,
			func() error { return nil },
			func(ctx context.Context) (configuredRunSummary, error) {
				if service.operationalSnapshot.USNMode=="volume-source-v1"{
                    // The new volume-first service must NEVER race its
                    // legacy per-root USN checkpoint or duplicate a baseline.
                    // Source processing and independent selective File-ID
                    // observations run in separate bounded workers.
                    return configuredRunSummary{
                        VersionID:service.operationalSnapshot.VersionID,
                        ConfigPath:service.operationalSnapshot.ConfigPath,
                        ConfiguredRoots:len(service.operationalSnapshot.GovernedRoots),
                        Complete:false,
                        Semantics:"FI volume-source capture with independent scoped processing and policy-driven File-ID observations; legacy USN checkpoint owner disabled",
                    },nil
                }
                return writeServiceRootCollector(
					ctx,
					service.operationalSnapshot,
				)
			},
			writeSupportingSourceRefresh,
			appendRecord,
		)
	}()

	go func() {
		if service.operationalSnapshot.USNMode=="volume-source-v1"{
            // Initialize or recover only the durable source anchor under the
            // collector gMSA; root inventory is a separate, one-shot process.
            if err:=ensureServiceUSNVolumeSourceBootstrap(
                ctx,service.operationalSnapshot,initializeFreshUSNVolumeSources);err!=nil{
                sourceDone<-err
                return
            }
            sourceDone<-runServiceUSNVolumeSourceLoop(
                ctx,service.operationalSnapshot,appendRecord,
                func(){close(sourceReady)})
        }else{
            sourceDone <- runServiceUSNLoop(
                ctx,service.usnInterval,
                func(ctx context.Context)(serviceUSNCatchUpSummary,error){
                    return writeServiceUSNCatchUp(ctx,service.operationalSnapshot)
                },
                appendRecord,
            )
        }
	}()

	go func() {
		select {
		case <-serviceStarted:
		case <-ctx.Done():
			securityDone <- nil
            return
		}
		securityDone <- runServiceWindowsSecurityLoop(
			ctx,
			service.securityInterval,
			liveServiceWindowsSecuritySource{operationalSnapshot: service.operationalSnapshot},
			appendRecord,
		)
	}()

	runningStatus := svc.Status{
		State:   svc.Running,
		Accepts: svc.AcceptStop | svc.AcceptShutdown,
	}
    volumeMode:=service.operationalSnapshot.USNMode=="volume-source-v1"
    if volumeMode{
        // Revalidating a large immutable USN history may be expensive. Keep
        // START_PENDING truthful and give SCM periodic checkpoints/wait hints
        // until every native source has established verified readiness.
        progress:=time.NewTicker(10*time.Second)
        defer progress.Stop()
        checkpoint:=uint32(1)
        ready:=false
        for !ready{
            select{
            case <-sourceReady:
                ready=true
            case err:=<-sourceDone:
                cancel()
                statuses<-svc.Status{State:svc.StopPending}
                <-rootDone
                <-securityDone
                if err==nil {
                    err=errors.New("native source supervisor exited before service readiness")
                }
                recordFICollectorStartupFailure(
                    service.operationalSnapshot.StateDir,"native-source-startup",err)
                return false,1
            case <-progress.C:
                checkpoint++
                statuses<-svc.Status{
                    State:svc.StartPending,CheckPoint:checkpoint,WaitHint:startupWaitHintMS,
                }
            }
        }
    }
	statuses <- runningStatus

    rootActive:=true
    sourceActive:=true
    securityActive:=true
    var componentFailures error
    drain:=func(first error)error{
        cancel()
        all:=[]error{first,componentFailures}
        if rootActive{all=append(all,<-rootDone);rootActive=false}
        if sourceActive{all=append(all,<-sourceDone);sourceActive=false}
        if securityActive{all=append(all,<-securityDone);securityActive=false}
        return errors.Join(all...)
    }
    preserveCapture:=func(name string,err error) {
        if err==nil{err=errors.New("FI component exited without service shutdown")}
        record:=serviceRuntimeRecord{
            Version:serviceRuntimeVersion,RecordKind:"ServiceComponentStopped",
            ObservedAt:serviceNow(),Outcome:serviceOutcomeFailed,
            Error:fmt.Sprintf("component=%s; %v; original USN capture remains running",name,err),
        }
        if recordErr:=appendRecord(record);recordErr!=nil{
            fmt.Fprintf(os.Stderr,"FI component failure telemetry could not persist: %v\n",recordErr)
            err=errors.Join(err,recordErr)
        }
        componentFailures=errors.Join(componentFailures,err)
    }
    for {
        select {
        case err:=<-sourceDone:
            sourceActive=false
            statuses<-svc.Status{State:svc.StopPending}
            if ctx.Err()==nil&&err==nil{
                err=errors.New("FI USN source supervisor exited without service shutdown")
            }
            if failure:=drain(err);failure!=nil{
                recordFICollectorStartupFailure(
                    service.operationalSnapshot.StateDir,"runtime-component-failure",failure)
                return false,1
            }
            return false,0
        case err:=<-rootDone:
            rootActive=false
            if volumeMode&&sourceActive {
                preserveCapture("SupportingRootCollector",err)
                continue
            }
            statuses<-svc.Status{State:svc.StopPending}
            if failure:=drain(err);failure!=nil{
                recordFICollectorStartupFailure(
                    service.operationalSnapshot.StateDir,"runtime-component-failure",failure)
                return false,1
            }
            return false,0
        case err:=<-securityDone:
            securityActive=false
            if volumeMode&&sourceActive {
                preserveCapture("WindowsSecurity",err)
                continue
            }
            statuses<-svc.Status{State:svc.StopPending}
            if failure:=drain(err);failure!=nil{
                recordFICollectorStartupFailure(
                    service.operationalSnapshot.StateDir,"runtime-component-failure",failure)
                return false,1
            }
            return false,0
        case request,ok:=<-requests:
            if !ok {
                statuses<-svc.Status{State:svc.StopPending}
                if drain(nil)!=nil{return false,1}
                return false,0
            }
            switch request.Cmd {
            case svc.Interrogate:
                statuses<-runningStatus
            case svc.Stop,svc.Shutdown:
                statuses<-svc.Status{State:svc.StopPending}
                if drain(nil)!=nil{return false,1}
                return false,0
            }
        }
    }

}

func recoverServiceSpoolPublications() error {
	spoolDir, err := spool.DefaultDir()
	if err != nil {
		return fmt.Errorf(
			"resolve FI spool directory for service startup recovery: %w",
			err,
		)
	}

	if _, err := spool.RecoverAbandonedPublications(spoolDir); err != nil {
		return fmt.Errorf(
			"recover FI spool publications at service startup: %w",
			err,
		)
	}

	return nil
}

func runServiceLoop(
	ctx context.Context,
	collectionInterval time.Duration,
	supportingRefreshInterval time.Duration,
	recoverStartup serviceStartupRecoveryFunc,
	collect serviceCollectorFunc,
	refresh serviceSupportingRefreshFunc,
	appendRecord serviceAppendRecordFunc,
) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if collectionInterval <= 0 || supportingRefreshInterval <= 0 {
		return errors.New("service intervals must be greater than zero")
	}
	if recoverStartup == nil ||
		collect == nil ||
		refresh == nil ||
		appendRecord == nil {
		return errors.New("service runtime dependency is nil")
	}

	if err := recoverStartup(); err != nil {
		return fmt.Errorf(
			"FI service startup recovery failed: %w",
			err,
		)
	}

	if err := appendRecord(serviceRuntimeRecord{
		Version:                   serviceRuntimeVersion,
		RecordKind:                "ServiceStarted",
		ObservedAt:                serviceNow(),
		CollectionInterval:        collectionInterval.String(),
		USNInterval:               currentServiceUSNInterval(),
		SecurityInterval:          currentServiceWindowsSecurityInterval(),
		SupportingRefreshInterval: supportingRefreshInterval.String(),
	}); err != nil {
		return err
	}

	if err := runConfiguredServiceCycle(ctx, collect, appendRecord); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return appendServiceStopped(appendRecord)
	}

	collectionTimer := time.NewTimer(collectionInterval)
	supportingRefreshTimer := time.NewTimer(supportingRefreshInterval)
	defer collectionTimer.Stop()
	defer supportingRefreshTimer.Stop()

	for {
		select {
		case <-ctx.Done():
			return appendServiceStopped(appendRecord)

		case <-collectionTimer.C:
			if err := runConfiguredServiceCycle(ctx, collect, appendRecord); err != nil {
				return err
			}
			if ctx.Err() != nil {
				return appendServiceStopped(appendRecord)
			}
			collectionTimer.Reset(collectionInterval)

		case <-supportingRefreshTimer.C:
			if err := runSupportingRefreshServiceCycle(ctx, refresh, appendRecord); err != nil {
				return err
			}
			if ctx.Err() != nil {
				return appendServiceStopped(appendRecord)
			}
			supportingRefreshTimer.Reset(supportingRefreshInterval)
		}
	}
}

func runConfiguredServiceCycle(
	ctx context.Context,
	collect serviceCollectorFunc,
	appendRecord serviceAppendRecordFunc,
) error {
	summary, collectionErr := collect(ctx)

	outcome := serviceOutcomePartial
	switch {
	case collectionErr != nil && errors.Is(collectionErr, context.Canceled) && ctx.Err() != nil:
		outcome = serviceOutcomeInterrupted
	case collectionErr != nil:
		outcome = serviceOutcomeFailed
	case summary.Complete:
		outcome = serviceOutcomeComplete
	}

	record := serviceRuntimeRecord{
		Version:         serviceRuntimeVersion,
		RecordKind:      "ConfiguredCollection",
		ObservedAt:      serviceNow(),
		Outcome:         outcome,
		ConfiguredRoots: summary.ConfiguredRoots,
		CompletedRoots:  summary.CompletedRoots,
		PartialRoots:    summary.PartialRoots,
		FailedRoots:     summary.FailedRoots,
	}
	if collectionErr != nil {
		record.Error = collectionErr.Error()
	}

	return appendRecord(record)
}

func runSupportingRefreshServiceCycle(
	ctx context.Context,
	refresh serviceSupportingRefreshFunc,
	appendRecord serviceAppendRecordFunc,
) error {
	summary, refreshErr := refresh(ctx)

	outcome := string(summary.Status)
	switch {
	case refreshErr != nil && errors.Is(refreshErr, context.Canceled) && ctx.Err() != nil:
		outcome = serviceOutcomeInterrupted
	case refreshErr != nil:
		outcome = serviceOutcomeFailed
	case outcome == "":
		outcome = serviceOutcomePartial
	}

	record := serviceRuntimeRecord{
		Version:                 serviceRuntimeVersion,
		RecordKind:              "SupportingSourceRefresh",
		ObservedAt:              serviceNow(),
		Outcome:                 outcome,
		SupportingRefreshStatus: string(summary.Status),
	}
	if refreshErr != nil {
		record.Error = refreshErr.Error()
	}

	return appendRecord(record)
}

func appendServiceStopped(appendRecord serviceAppendRecordFunc) error {
	return appendRecord(serviceRuntimeRecord{
		Version:    serviceRuntimeVersion,
		RecordKind: "ServiceStopped",
		ObservedAt: serviceNow(),
	})
}

func appendServiceRuntimeRecord(record serviceRuntimeRecord) error {
	path, err := serviceRuntimeLogPath()
	if err != nil {
		return err
	}
	return appendServiceRuntimeRecordAt(filepath.Dir(path), record)
}

func appendServiceRuntimeRecordAt(stateDir string, record serviceRuntimeRecord) error {
	serviceRuntimeLogMu.Lock()
	defer serviceRuntimeLogMu.Unlock()

	if record.Version != serviceRuntimeVersion {
		return errors.New("invalid service runtime record version")
	}
	if record.RecordKind == "" || record.ObservedAt == "" {
		return errors.New("invalid service runtime record")
	}
	if strings.TrimSpace(stateDir) == "" {
		return errors.New("service runtime state directory is required")
	}

	path := filepath.Join(stateDir, serviceRuntimeLogName)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}

	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(file)
	if err := encoder.Encode(record); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func serviceRuntimeLogPath() (string, error) {
	// Runtime diagnostic output must use the same configuration-bound custody
	// state root as the collector/sender locks and executable start journal.
	ownerPath, err := runtimeowner.DefaultPath()
	if err != nil {
		return "", fmt.Errorf("resolve FI service runtime journal custody: %w", err)
	}
	return filepath.Join(filepath.Dir(ownerPath), serviceRuntimeLogName), nil
}

func serviceNow() string {
	return time.Now().UTC().Format(serviceTimestampLayout)
}


// recordFICollectorStartupFailure fsyncs the exact failing stage into the
// protected collector-writable custody state journal. The installer reads it
// BEFORE it rolls back FI-owned directories, and includes it in its retained
// console transcript and transaction record. It is diagnostic evidence only:
// no failure record can authorize capture or source cursor advancement.
func recordFICollectorStartupFailure(stateDir, phase string, cause error) {
	if cause == nil {
		cause = errors.New("FICollector returned failed status without an error")
	}
	if phase == "" {
		phase = "unknown-startup-phase"
	}
	record := serviceRuntimeRecord{
		Version: serviceRuntimeVersion,
		RecordKind: "ServiceStartupFailed",
		ObservedAt: serviceNow(),
		Outcome: serviceOutcomeFailed,
		Error: phase + ": " + cause.Error(),
	}
	if err := appendServiceRuntimeRecordAt(stateDir, record); err != nil {
		fmt.Fprintf(os.Stderr,
			"FICollector startup failed: %s; durable startup diagnostic write failed: %v\n",
			record.Error, err)
	}
}

// Even failures before svc.Run must have an opportunity to write into the
// approved installed state's journal. If configuration itself cannot load,
// the existing stderr error is retained and FI still refuses to start.
func recordFICollectorStartupFailureFromInstalledConfig(phase string, cause error) {
	value, _, err := config.LoadDefault()
	if err != nil {
		fmt.Fprintf(os.Stderr,
			"FICollector startup diagnostic unavailable: load installed configuration: %v\n", err)
		return
	}
	recordFICollectorStartupFailure(value.Storage.StateDir, phase, cause)
}
