// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build freebsd

package transportreceiver

import (
    "bufio"
    "bytes"
    "io"
    "os"
    "path/filepath"
    "testing"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/generationrecorder"
    "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

func TestRollingListenerExplicitIsolatedConfiguration(t *testing.T){
    config:=validTestConfig(t)
    if err:=validateRollingListener(config);err!=nil{t.Fatal(err)}
    if _,err:=receiveAuthenticatedApplication(bufio.NewReader(bytes.NewBufferString(transportgeneration.RollingInventoryMagic)),io.Discard,config,time.Now());err==nil{t.Fatal("disabled rolling protocol accepted")}
    custody,recorded:=t.TempDir(),t.TempDir()
    for _,dir:=range []string{custody,recorded}{if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}}
    config.Rolling=&RollingListenerConfig{CustodyRoot:custody,RecordedRoot:recorded,MaxEnvelopeBytes:1<<30,MaxWireBytes:1<<30,MaxBatchDataBytes:512<<20,MaxManifestBytes:1<<20,DecoderConcurrency:4,CPUTargetPercent:85,MinFreeBytes:1,SessionTimeout:time.Hour,Intake:generationrecorder.DefaultRollingIntakeLimits()}
    if err:=validateRollingListener(config);err!=nil{t.Fatal(err)}
    if err:=prepareRollingListener(&config);err!=nil{t.Fatal(err)}
    if config.rollingCoordinator==nil{t.Fatal("coordinator not initialized")}
    if _,err:=os.Stat(filepath.Join(recorded,"ready-v1"));err!=nil{t.Fatal(err)}
    config.Rolling.CustodyRoot=config.CustodyRoot
    if err:=validateRollingListener(config);err==nil{t.Fatal("legacy custody overlap accepted")}
    config.Rolling.CustodyRoot=custody
    config.Rolling.Intake.MaxInFlightBytes=1
    if err:=validateRollingListener(config);err==nil{t.Fatal("batch exceeds byte budget")}
    config.Rolling.Intake=generationrecorder.DefaultRollingIntakeLimits()
    config.Rolling.Intake.MaxWorkers=9
    if err:=validateRollingListener(config);err==nil{t.Fatal("worker ceiling exceeds connection limit")}
    config.Rolling.Intake=generationrecorder.DefaultRollingIntakeLimits()
    handoff:=t.TempDir()
    if err:=os.Chmod(handoff,0700);err!=nil{t.Fatal(err)}
    config.Rolling.AcceptanceRoot=handoff
    if err:=validateRollingListener(config);err==nil{t.Fatal("invalid retirement limits accepted")}
    config.Rolling.ReclaimInterval=time.Second
    config.Rolling.ReclaimBatchLimit=128
    if err:=validateRollingListener(config);err!=nil{t.Fatal(err)}
    config.Rolling.AcceptanceRoot=recorded
    if err:=validateRollingListener(config);err==nil{t.Fatal("overlapping acceptance root accepted")}
}
