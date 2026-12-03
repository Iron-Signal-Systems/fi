// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import(
 "context"
 "path/filepath"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/supportingstate"
)

func TestBoundedSupportingRefreshUsesOnlyServerLane(t *testing.T){
 state,spoolDir:=t.TempDir(),t.TempDir()
 a:=capturecapacity.Authority{Reserve:func(uint64)(func(uint64)error,error){return func(uint64)error{return nil},nil},Poison:func()error{return nil}}
 lane:=boundedBaselineLane{state:state,spool:spoolDir,capacity:a,volumeGUID:"native-c",producer:ficustody.ServerProducer}
 ctx:=context.WithValue(context.Background(),boundedBaselineLaneKey{},lane)
 s,err:=supportingRefreshStorageForContext(ctx)
 if err!=nil||!s.bounded||s.spool!=spoolDir||s.sidState!=filepath.Join(state,supportingstate.DefaultStateFileName)||filepath.Dir(s.journal)!=state{t.Fatalf("incorrect supporting lane: %+v %v",s,err)}
 lane.producer=ficustody.GovernedProducer
 ctx=context.WithValue(context.Background(),boundedBaselineLaneKey{},lane)
 if _,err:=supportingRefreshStorageForContext(ctx);err==nil{t.Fatal("peer producer admitted")}
}
