// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
    "context"
    "errors"
    "fmt"
    "os"
    "os/exec"
    "path/filepath"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/config"
    "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/runtimeowner"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/objbroker"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/usn"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/usnbroker"
    "golang.org/x/sys/windows/svc"
    "golang.org/x/sys/windows"
)

const governedRootCollectorServiceName = usnbroker.GovernedCollectorServiceName
const governedRootRetryInterval = 30*time.Second

// The new SCM owner deliberately owns only governed evaluation work.
// Do not acquire FICollector's exclusive runtime-owner lock or recover
// another writer's spool state. FICollector owns source startup recovery.
type fiGovernedRootCollectorService struct {
    stateDir string
    runPass func(context.Context)error
    live func(context.Context)error
    appendRecord serviceAppendRecordFunc
    recoverStartup func()error
}

func runGovernedRootCollectorService()error{
    value,path,err:=config.LoadDefault()
    if err!=nil{return err}
    if value.VersionID!=config.Version11||value.Collector.USNMode!="volume-source-v1"{
        return errors.New("governed collector requires volume-source-v1 config")
    }
    if value.BoundedStorage.Configured(){return runBoundedGovernedCollectorService(value,path)}
    if value.Storage.Layout==config.IndependentStorageLayout{
        p,err:=prepareIndependentProducerRuntime(value,ficustody.GovernedProducer)
        if err!=nil{return err}
        owner,err:=runtimeowner.Acquire()
        if err!=nil{return err}
        defer owner.Close()
        if err:=installBaselineProducerJob(value,value.ProducerResources.Governed);err!=nil{return err}
        stateDir:=p.paths.State
        // Each producer recovers its own prepared pairs before any new
        // child starts. No SCM dependency on FICollector or FIUSNEngine.
        return svc.Run(governedRootCollectorServiceName,&fiGovernedRootCollectorService{
            stateDir:stateDir,
            recoverStartup:recoverServiceSpoolPublications,
            runPass:func(ctx context.Context)error{return governedRootServicePass(ctx,stateDir)},
            appendRecord:func(r serviceRuntimeRecord)error{return appendServiceRuntimeRecordAt(stateDir,r)},
        })
    }
    if err:=usn.VerifyVolumeSourceStorageIsolation(value);err!=nil{return err}
    stateDir:=filepath.Join(value.Storage.StateDir,"governed-collector")
    return svc.Run(governedRootCollectorServiceName,&fiGovernedRootCollectorService{
        stateDir:stateDir,
        runPass:func(ctx context.Context)error{
            return governedRootServicePass(ctx,value.Storage.StateDir)
        },
        live:func(ctx context.Context)error{return objbroker.ServeGovernedObservation(ctx,value.GovernedRoots)},
        appendRecord:func(record serviceRuntimeRecord)error{
            return appendServiceRuntimeRecordAt(stateDir,record)
        },
    })
}

// A separate supervisor is responsive to SCM Stop while a child is scanning
// or blocked on storage. Cancellation joins that child before SCM reports exit.
func (s *fiGovernedRootCollectorService) Execute(_ []string,changes <-chan svc.ChangeRequest,
    statuses chan<- svc.Status)(bool,uint32){
    statuses<-svc.Status{State:svc.StartPending,CheckPoint:1,WaitHint:30000}
    if s.runPass==nil||s.appendRecord==nil||s.stateDir==""{return false,1}
    if s.recoverStartup!=nil{
        if err:=s.recoverStartup();err!=nil{
            _=s.appendRecord(serviceRuntimeRecord{Version:serviceRuntimeVersion,RecordKind:"GovernedCollectorRecoveryFailed",ObservedAt:serviceNow(),Outcome:serviceOutcomeFailed,Error:err.Error()})
            return false,1
        }
    }
    ctx,cancel:=context.WithCancel(context.Background())
    defer cancel()
    if err:=s.appendRecord(serviceRuntimeRecord{Version:serviceRuntimeVersion,
        RecordKind:"GovernedCollectorStarted",ObservedAt:serviceNow(),Outcome:serviceOutcomeComplete});err!=nil{
        return false,1
    }
    running:=svc.Status{State:svc.Running,Accepts:svc.AcceptStop|svc.AcceptShutdown}
    statuses<-running
    done:=make(chan error,1)
    go func(){
        done<-runGovernedCollectorLanes(ctx,s.runPass,s.live,s.appendRecord)
    }()
    stop:=func()(bool,uint32){
        cancel()
        statuses<-svc.Status{State:svc.StopPending,CheckPoint:1,WaitHint:30000}
        tick:=time.NewTicker(5*time.Second)
        defer tick.Stop()
        checkpoint:=uint32(1)
        for{
            select{
            case err:=<-done:
                if err!=nil{return false,1}
                return false,0
            case <-tick.C:
                checkpoint++
                statuses<-svc.Status{State:svc.StopPending,CheckPoint:checkpoint,WaitHint:30000}
            }
        }
    }
    for{
        select{
        case err:=<-done:
            if err!=nil{return false,1}
            return false,0
        case request,ok:=<-changes:
            if !ok||request.Cmd==svc.Stop||request.Cmd==svc.Shutdown{return stop()}
            if request.Cmd==svc.Interrogate{statuses<-running}
        }
    }
}

func runGovernedRootSupervisor(ctx context.Context,retry time.Duration,
    pass func(context.Context)error,appendRecord serviceAppendRecordFunc)error{
    if ctx==nil||retry<=0||pass==nil||appendRecord==nil{
        return errors.New("governed collector supervisor requires bounded retry and durable telemetry")
    }
    for{
        if ctx.Err()!=nil{return nil}
        err:=pass(ctx)
        if err==nil{<-ctx.Done();return nil}
        if ctx.Err()==nil{
            if logErr:=appendRecord(serviceRuntimeRecord{Version:serviceRuntimeVersion,
                RecordKind:"GovernedCollectorPassFailed",ObservedAt:serviceNow(),
                Outcome:serviceOutcomePartial,Error:err.Error()});logErr!=nil{return errors.Join(err,logErr)}
        }
        if ctx.Err()!=nil{return nil}
        timer:=time.NewTimer(retry)
        select{
        case <-ctx.Done():timer.Stop();return nil
        case <-timer.C:
        }
    }
}

func governedRootServicePass(ctx context.Context,stateDir string)error{
    value,_,err:=config.LoadDefault()
    if err!=nil{return err}
    if value.VersionID!=config.Version11||value.Collector.USNMode!="volume-source-v1"{
        return errors.New("governed collector configuration authority changed")
    }
    if value.Storage.Layout==config.IndependentStorageLayout{
        projected,err:=deriveIndependentProducerConfig(value,ficustody.GovernedProducer)
        if err!=nil{return err}
        value=projected.operational
    }else{
        if err:=awaitLegacyGovernedCollectorGate();err!=nil{return err}
    }
    if !sameGovernedCollectorStateRoot(value.Storage.StateDir,stateDir){
        return errors.New("governed collector configuration authority changed")
    }
    if len(value.GovernedRoots)!=len(value.RootBaselines){return errors.New("governed baseline configuration mismatch")}
    image,err:=os.Executable()
    if err!=nil{return err}
    binary:=rootEvaluationWorkerImage(image)
    var failures error
    for i,root:=range value.GovernedRoots{
        if err:=ctx.Err();err!=nil{return err}
        meta:=value.RootBaselines[i]
        rootState:=rootEvaluationStateDir(stateDir,root)
        if meta.Baseline{
            if err:=verifyRootEvaluationCompletionReference(rootState,root,meta.BaselineDate,meta.BaselineCompletion);err!=nil{
                failures=errors.Join(failures,fmt.Errorf("root %q verified receipt: %w",root,err))
            }
            continue
        }
        // A sealed Partial attempt is not a reason to silently rescan.
        // A complete receipt awaiting the protected config publisher is
        // also not re-executed. Check the persisted receipt, not child exit.
        if _,err:=completedGovernedRootEvaluationOutcome(rootState,root);err==nil{continue}
        command:=exec.CommandContext(ctx,binary,"-root-evaluation",root)
        logs:=&boundedRootEvalOutput{}
        command.Stdout=logs
        command.Stderr=logs
        if err:=command.Run();err!=nil{
            if ctx.Err()!=nil{return ctx.Err()}
            failures=errors.Join(failures,fmt.Errorf("root %q child: %w; output tail: %s",root,err,logs.String()))
            continue
        }
        if _,err:=completedGovernedRootEvaluationOutcome(rootState,root);err!=nil{
            failures=errors.Join(failures,fmt.Errorf("root %q exited without verified receipt: %w",root,err))
        }
    }
    return failures
}

func sameGovernedCollectorStateRoot(left,right string)bool{
    return filepath.Clean(left)==filepath.Clean(right)
}

// A registered dedicated service is the sole governed baseline scheduler,
// even when that service is temporarily stopped. FICollector must never
// silently take over its work. An unknown SCM state is a reported gap.
func governedCollectorRegistered()(bool,error){
    manager,err:=windows.OpenSCManager(nil,nil,windows.SC_MANAGER_CONNECT)
    if err!=nil{return false,err}
    defer windows.CloseServiceHandle(manager)
    name,err:=windows.UTF16PtrFromString(governedRootCollectorServiceName)
    if err!=nil{return false,err}
    handle,err:=windows.OpenService(manager,name,windows.SERVICE_QUERY_STATUS)
    if errors.Is(err,windows.ERROR_SERVICE_DOES_NOT_EXIST){return false,nil}
    if err!=nil{return false,err}
    defer windows.CloseServiceHandle(handle)
    return true,nil
}

func routeGovernedBaselineScheduler(ctx context.Context,
    registered func()(bool,error),legacy func(),appendRecord serviceAppendRecordFunc){
    if ctx.Err()!=nil{return}
    dedicated,err:=registered()
    if err!=nil{
        _=appendRecord(serviceRuntimeRecord{Version:serviceRuntimeVersion,
            RecordKind:"GovernedCollectorRouting",ObservedAt:serviceNow(),Outcome:serviceOutcomePartial,
            Error:"SCM registration unproven; legacy governed scheduler withheld: "+err.Error()})
        return
    }
    if dedicated{
        _=appendRecord(serviceRuntimeRecord{Version:serviceRuntimeVersion,
            RecordKind:"GovernedCollectorRouting",ObservedAt:serviceNow(),
            Outcome:"DelegatedToIndependentService"})
        return
    }
    // Existing unreleased installations still use the original child.
    // Never execute this fallback when the dedicated service is registered.
    legacy()
}


// Baseline and live observation are independent lanes. A failure of the
// native authenticated endpoint stops this service visibly, never FICollector.
func runGovernedCollectorLanes(ctx context.Context,pass,live func(context.Context)error,appendRecord serviceAppendRecordFunc)error{
 if live==nil{return runGovernedRootSupervisor(ctx,governedRootRetryInterval,pass,appendRecord)}
 child,cancel:=context.WithCancel(ctx);defer cancel()
 exits:=make(chan error,2)
 go func(){exits<-runGovernedRootSupervisor(child,governedRootRetryInterval,pass,appendRecord)}()
 go func(){exits<-live(child)}()
 first:=<-exits
 if child.Err()==nil&&first==nil{first=errors.New("governed collector lane exited unexpectedly")}
 cancel()
 return errors.Join(first,<-exits)
}

// Only the retained legacy shared-spool service requires this gate.
func awaitLegacyGovernedCollectorGate()error{
    manager,err:=windows.OpenSCManager(nil,nil,windows.SC_MANAGER_CONNECT)
    if err!=nil{return err}
    defer windows.CloseServiceHandle(manager)
    name,err:=windows.UTF16PtrFromString(windowsServiceName)
    if err!=nil{return err}
    collector,err:=windows.OpenService(manager,name,windows.SERVICE_QUERY_STATUS)
    if err!=nil{return err}
    defer windows.CloseServiceHandle(collector)
    var status windows.SERVICE_STATUS
    if err:=windows.QueryServiceStatus(collector,&status);err!=nil{return err}
    if status.CurrentState!=uint32(svc.Running){return errors.New("FI source startup/spool recovery not yet ready")}

    return nil
}
