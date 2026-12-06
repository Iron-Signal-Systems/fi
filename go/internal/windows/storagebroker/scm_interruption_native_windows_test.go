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
	"path/filepath"

	"github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const scmFixturePrefix = "ISS-FI-RecoveryFixture-"
var scmFixtureService = flag.String("fi-native-scm-fixture", "", "disposable native SCM test service name")

var scmFixturePipe = flag.String("fi-native-scm-pipe", "", "disposable accounting fixture pipe")
var scmFixtureFile = flag.String("fi-native-scm-file", "", "disposable accounting fixture file")
var scmFixtureRoot = flag.String("fi-native-scm-root", "", "disposable accounting root")

type scmFixtureHandler struct{}

func openSCMFixtureWriter() (windows.Handle, error) {
 if *scmFixturePipe == "" { return 0, nil }
 if !strings.HasPrefix(*scmFixturePipe, fixturePipePrefix) || filepath.Base(*scmFixtureFile) != "interrupted.bin" || *scmFixtureRoot == "" {
  return 0, errors.New("invalid disposable writer arguments")
 }
 // Subsequent starts do not alter the recovered fixture.
 if _, err := os.Stat(*scmFixtureFile); err == nil { return 0,nil } else if !errors.Is(err,os.ErrNotExist) { return 0,err }
 p,err:=windows.UTF16PtrFromString(*scmFixturePipe)
 if err!=nil{return 0,err}
 h,err:=windows.CreateFile(p,clientAccess,0,nil,windows.OPEN_EXISTING,windows.FILE_FLAG_OVERLAPPED|clientSQOS,0)
 if err!=nil{return 0,err}
 fail:=func(err error)(windows.Handle,error){_ =windows.CloseHandle(h);return 0,err}
 ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second)
 defer cancel()
 c,err:=ficustody.NewAccountingClient(&stream{ctx:ctx,h:h})
 if err!=nil{return fail(err)}
 if _,err:=c.Reserve(*scmFixtureRoot,256);err!=nil{return fail(err)}
 file,err:=os.OpenFile(*scmFixtureFile,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
 if err!=nil{return fail(err)}
 _,writeErr:=file.Write(make([]byte,73))
 err=errors.Join(writeErr,file.Sync(),file.Close())
 if err!=nil{return fail(err)}
 // Keep the actual pipe open until process exit, without settlement.
 return h,nil
}

func (scmFixtureHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending, WaitHint: 25000}
	h,err:=openSCMFixtureWriter()
	if err!=nil{return true,1}
	_ = h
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
	native := prepareSCMNativePartition(t,ctx)
	pipeName:=fmt.Sprintf("%s%d-%d",fixturePipePrefix,os.Getpid(),time.Now().UnixNano())
	writerName:=prefix+"2"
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
		args:=[]string{"-test.run=^TestNativeSCMFixtureServiceHelper$","-fi-native-scm-fixture="+name}
		if role=="FIUSNEngine"{
			args=append(args,"-fi-native-scm-pipe="+pipeName,"-fi-native-scm-file="+native.file,"-fi-native-scm-root="+native.target.ID)
		}
		s, err := m.CreateService(name, exe, mgr.Config{
			ServiceType: windows.SERVICE_WIN32_OWN_PROCESS,
			StartType: mgr.StartManual,
			DisplayName: name,
			SidType: windows.SERVICE_SID_TYPE_UNRESTRICTED,
		}, args...)
		if err != nil {
			t.Fatalf("create disposable service %s: %v", role, err)
		}
		names[role], services[role] = name, s
	}
	targetSID,_,_,err:=windows.LookupSID("", "NT SERVICE\\"+writerName)
	if err!=nil{t.Fatal(err)}
	a,err:=ficustody.NewStorageAccounting([]ficustody.AccountedRoot{native.target,native.peer},ficustody.NativeVolumeFreeBytes)
	if err!=nil{t.Fatal(err)}
	sessions,err:=ficustody.NewAccountingSessions(a,[]ficustody.AccountingGrant{
		{Principal:targetSID.String(),Roots:[]string{native.target.ID}},
		{Principal:"fixture-peer",Roots:[]string{native.peer.ID}},
	})
	if err!=nil{t.Fatal(err)}
	peerSession,err:=sessions.OpenAuthenticated("fixture-peer")
	if err!=nil{t.Fatal(err)}
	defer peerSession.Close()
	clients:=map[string]*windows.SID{targetSID.String():targetSID}
	sa,err:=pipeSecurity(clients)
	if err!=nil{t.Fatal(err)}
	p,err:=windows.UTF16PtrFromString(pipeName)
	if err!=nil{t.Fatal(err)}
	pipe,err:=windows.CreateNamedPipe(p,3|windows.FILE_FLAG_OVERLAPPED|firstInstance,pipeRejectRemote,1,pipeBuffer,pipeBuffer,0,sa)
	if err!=nil{t.Fatal(err)}
	defer windows.CloseHandle(pipe)
	pipeCtx,pipeCancel:=context.WithCancel(ctx)
	pipeDone:=make(chan struct{})
	pipeResult:=make(chan error,1)
	go func(){
		defer close(pipeDone)
		_,err:=overlapped(pipeCtx,pipe,0,func(ov *windows.Overlapped)(uint32,error){return 0,windows.ConnectNamedPipe(pipe,ov)})
		if err!=nil&&!errors.Is(err,windows.ERROR_PIPE_CONNECTED){pipeResult<-err;return}
		pipeResult<-ficustody.ServeAccountingConnection(&stream{ctx:pipeCtx,h:pipe},sessions,func()(string,error){return authenticate(pipe,clients)})
	}()
	defer func(){pipeCancel();<-pipeDone}()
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
	before,err:=a.Usage(native.target.ID)
	if err!=nil||before.ReservedBytes!=256||before.UsedBytes!=0||before.Poisoned{t.Fatalf("writer did not reserve: %+v %v",before,err)}
	// Inject the root-only fault while the native reservation is outstanding.
	_ =a.PoisonRoot(native.target.ID)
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
		select{
		case err:=<-pipeResult:
			if !errors.Is(err,ficustody.ErrStorageAccountingPoisoned){return fmt.Errorf("dirty native disconnect: %v",err)}
		case <-ctx.Done():return ctx.Err()
		}
		blockers,err:=sessions.RootRecoveryBlockers(native.target.ID)
		if err!=nil||len(blockers)!=0{return fmt.Errorf("native session did not detach: %v %v",blockers,err)}
		u,err:=a.Usage(native.target.ID)
		if err!=nil||!u.Poisoned||u.ReservedBytes!=256||u.UsedBytes!=0{return fmt.Errorf("abandoned charge lost: %+v %v",u,err)}
		return native.withFixtureCleanupGuard(func()error{
		return sessions.ReconcilePoisonedRootAndRecover(ctx,native.target.ID,func()(ficustody.AccountedRoot,error){
			if err:=verify();err!=nil{return ficustody.AccountedRoot{},err}
			if _,err:=sessions.OpenAuthenticated(targetSID.String());!errors.Is(err,ficustody.ErrAccountingRecoveryBusy){return ficustody.AccountedRoot{},fmt.Errorf("conflicting session admitted: %v",err)}
			m,err:=ficustody.MeasureQuiescentProducerPartition(ctx,native.placement,native.witness,native.writers,native.policies,ficustody.USNProducer,100)
			if err!=nil{return ficustody.AccountedRoot{},err}
			if m.Payload.UsedBytes!=73{return ficustody.AccountedRoot{},fmt.Errorf("expected 73 native bytes: %+v",m.Payload)}
			return m.Payload,verify()
		},func()error{
			if err:=verify();err!=nil{return err}
			r,err:=peerSession.Reserve(native.peer.ID,20)
			if err!=nil{return err}
			return peerSession.Finish(r,20)
		})
		})
	}); err != nil {
		t.Fatal(err)
	}
	after,err:=a.Usage(native.target.ID)
	if err!=nil||after.Poisoned||after.ReservedBytes!=0||after.UsedBytes!=73{t.Fatalf("native reconciliation failed: %+v %v",after,err)}
	peerUsage,err:=a.Usage(native.peer.ID)
	if err!=nil||peerUsage.Poisoned||peerUsage.UsedBytes!=20{t.Fatalf("peer continuity: %+v %v",peerUsage,err)}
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
