// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
	"context"
    "fmt"
    "strings"
	"os"

	"github.com/Iron-Signal-Systems/fi/go/internal/config"
	"github.com/Iron-Signal-Systems/fi/go/internal/windows/process"
    "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/privilegedaudit"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/usn"
	"github.com/Iron-Signal-Systems/fi/go/internal/volumecoverage"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/storagebroker"
	"github.com/Iron-Signal-Systems/fi/go/internal/windows/volumeinventory"
	"github.com/Iron-Signal-Systems/fi/go/internal/windows/usnbroker"
	"golang.org/x/sys/windows/svc"
    "golang.org/x/sys/windows/svc/eventlog"
)

type fiUSNReaderService struct{}

// Preserve native startup causes in the Windows Application log even if
// installer rollback removes the FI-owned runtime directories. Logging
// failure cannot override the original service exit status.
func readerFailure(stage string,err error)(bool,uint32){
 if err==nil{err=fmt.Errorf("unexpected FIUSNReader failure")}
 if logger,e:=eventlog.Open(usnbroker.HelperServiceName);e==nil{
  _=logger.Error(1,fmt.Sprintf("FIUSNReader %s: %v",stage,err))
  _=logger.Close()
 }
 return true,1
}

func main() {
	if err := svc.Run(usnbroker.HelperServiceName, &fiUSNReaderService{}); err != nil {
		os.Exit(1)
	}
}

func (service *fiUSNReaderService) Execute(
	_ []string,
	requests <-chan svc.ChangeRequest,
	statuses chan<- svc.Status,
) (bool, uint32) {
	statuses <- svc.Status{State: svc.StartPending}

	value, _, err := config.LoadDefault()
	if err != nil{return readerFailure("load configuration",err)}
    if value.VersionID!=config.Version11{return readerFailure("configuration version",fmt.Errorf("unexpected version %s",value.VersionID))}
	if err:=process.InstallConfiguredServiceCPUJob(value.ProducerResources.ServiceCPU.USNReader);err!=nil{return readerFailure("CPU policy",err)}
	governedRoots := append([]string(nil), value.GovernedRoots...)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Authority for the privileged raw journal broker must be the native
	// host-wide NTFS source inventory, including the system/custody volume,
	// even where no governed root exists. Configured roots remain the separate
	// strict authority for object operations.
	inventory, err := volumeinventory.Discover(ctx)
	if err != nil {return readerFailure("native volume discovery",err)}
	plan, err := volumecoverage.Build(inventory)
	if err != nil {return readerFailure("volume coverage",err)}
	if err := usnbroker.ValidateNativeSourceAuthority(governedRoots,plan.Sources);err != nil {
		return readerFailure("native source authority",err)
	}
    // Reuse the same placement resolver used by the bounded producers.
    // Only the installed config and discovered source inventory supply routes.
    var stateRoots map[string]string
    var auditWitness func()(string,error)
    if value.BoundedStorage.Configured(){
        startup,err:=storagebroker.StartupConfigFromSources(value,plan.Sources)
        if err!=nil{return readerFailure("bounded server state placement",err)}
        if value.Storage.DataRoot!=""{
            path,err:=privilegedaudit.DirectoryForDataRoot(value.Storage.DataRoot)
            if err!=nil{return readerFailure("configured audit placement",err)}
            actual,err:=privilegedaudit.Directory()
            if err!=nil||!strings.EqualFold(path,actual){return readerFailure("configured audit placement",fmt.Errorf("helper path differs from configured data root: %v",err))}
            var volume records.VolumeIdentity
            for _,source:=range plan.Sources{
                if len(path)>=3&&strings.EqualFold(source.RepresentativeRoot,path[:3]){volume=source.VolumeIdentity;break}
            }
            if err:=records.ValidateVolumeIdentity(volume);err!=nil{return readerFailure("configured audit source",err)}
            writer,err:=ficustody.CurrentWriterTokenSID()
            if err!=nil{return readerFailure("configured audit writer",err)}
            auditWitness=func()(string,error){
                w,err:=ficustody.ReadConfiguredNativeRoot(path,records.USNRootConfiguredStorage,writer,volume)
                if err!=nil{return "",err}
                return usn.BoundedWitnessHash(w)
            }
            if _,err:=auditWitness();err!=nil{return readerFailure("configured audit native witness",err)}
        }
        stateRoots=make(map[string]string,len(startup.SourceGUIDs))
        for drive:=range startup.SourceGUIDs{
            lane,err:=startup.Placement.Lane(drive,ficustody.ServerProducer)
            if err!=nil{return readerFailure("bounded server state route",err)}
            stateRoots[drive]=lane.Producer.State
        }
    }

	done := make(chan error, 1)
    admitted:=make(chan struct{})
	go func() {
        if stateRoots!=nil{
            if auditWitness!=nil{
                done <- usnbroker.ServeReadyWithConfiguredAudit(ctx,governedRoots,plan.Sources,stateRoots,func(){close(admitted)},auditWitness)
                return
            }
            done <- usnbroker.ServeReadyWithStateRoots(ctx,governedRoots,plan.Sources,stateRoots,func(){close(admitted)})
            return
        }
		done <- usnbroker.ServeReady(ctx, governedRoots,plan.Sources,value.Storage.StateDir,func(){close(admitted)},value.Storage.Layout==config.IndependentStorageLayout,value.ProducerResources.Configured())
	}()
    // A registered service is not ready merely because its broker
    // goroutine was launched. Never report Running before pipe admission.
    select{
    case err:=<-done:
        return readerFailure("initial pipe admission",err)
    case <-admitted:
    }

	running := svc.Status{
		State:   svc.Running,
		Accepts: svc.AcceptStop | svc.AcceptShutdown,
	}
	statuses <- running

	for {
		select {
		case err := <-done:
			statuses <- svc.Status{State: svc.StopPending}
			if err != nil {
				return readerFailure("broker runtime",err)
			}
			return false, 0

		case request, ok := <-requests:
			if !ok {
				cancel()
				usnbroker.Wake()
				err := <-done
				if err != nil {
					return false, 1
				}
				return false, 0
			}

			switch request.Cmd {
			case svc.Interrogate:
				statuses <- running

			case svc.Stop, svc.Shutdown:
				statuses <- svc.Status{State: svc.StopPending}
				cancel()
				usnbroker.Wake()
				err := <-done
				if err != nil {
					return false, 1
				}
				return false, 0
			}
		}
	}
}
