// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import "testing"

func TestGovernedObservationExclusiveInvocation(t *testing.T){
 const own=`C:\Program Files\FI\fi-governed-observation-engine.exe`
 const peer=`C:\Program Files\FI\fi-collector.exe`
 const arg=governedObservationEngineArgument
 for _,tc:=range []struct{image string;args []string;selected,bad bool}{
  {own,[]string{arg},true,false},
  {own,nil,false,true},
  {own,[]string{"-service"},false,true},
  {own,[]string{arg,"-run"},false,true},
  {peer,[]string{arg},false,true},
  {peer,[]string{"-run",arg},false,true},
  {peer,[]string{"-service"},false,false},
 }{
  got,err:=governedObservationInvocation(tc.image,tc.args)
  if got!=tc.selected||(err!=nil)!=tc.bad{t.Fatalf("%+v: %v %v",tc,got,err)}
 }
}
