// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
//go:build windows

package main

import (
 "testing"
 "github.com/Iron-Signal-Systems/fi/go/internal/config"
)

func TestFIWriteoverDirectoryBoundaryPreservesGovernedRoots(t *testing.T){
 old:=config.Config{Storage:config.StorageSettings{
  SpoolDir:"C:\\ProgramData\\FI\\spool",
  StageDir:"C:\\ProgramData\\FI\\transport-v2-drain\\stage",
  StateDir:"C:\\ProgramData\\FI\\state",
  USNCaptureDir:"C:\\ProgramData\\FI\\usn-capture",
 }}
 dirs,err:=writeoverOwnedTrees("C:\\ProgramData\\FI","C:\\Program Files\\FI",old,[]string{"G:\\FI-Test"})
 if err!=nil{t.Fatal(err)}
 if len(dirs)!=2{t.Fatalf("writeover must delete exactly two FI-owned roots, got %v",dirs)}
 for _,p:=range dirs{if nestedFIPath(p,"G:\\FI-Test")||nestedFIPath("G:\\FI-Test",p){t.Fatalf("governed files at risk: %s",p)}}
 old.Storage.SpoolDir="G:\\FI-Test\\FI\\spool"
 if _,err:=writeoverOwnedTrees("C:\\ProgramData\\FI","C:\\Program Files\\FI",old,[]string{"G:\\FI-Test"});err==nil{
  t.Fatal("FI-owned but governed path erroneously accepted for recursive deletion")
 }
 old.Storage.SpoolDir="G:\\Unrelated"
 if _,err:=writeoverOwnedTrees("C:\\ProgramData\\FI","C:\\Program Files\\FI",old,[]string{"G:\\FI-Test"});err==nil{
  t.Fatal("unowned path was accepted for recursive deletion")
 }
}

func TestFIWriteoverDoesNotRemoveUnownedServiceExecutable(t *testing.T){
 root:="C:\\Program Files\\FI"
 q:="\""
 examples:=[]struct{path string;allow bool}{
  {q+"C:\\Program Files\\FI\\fi-collector.exe"+q+" -service",true},
  {"C:\\Program Files\\FI\\fi-collector.exe -service",false},
  {q+"C:\\Program Files\\FI\\..\\Unrelated\\foo.exe"+q,false},
  {q+"C:\\Program Files\\FI-malicious\\foo.exe"+q,false},
  {q+"C:\\Windows\\System32\\svchost.exe"+q,false},
 }
 for _,sample:=range examples{
  if got:=ownedFIServiceExecutable(root,sample.path);got!=sample.allow{
   t.Errorf("FI service path %q allow=%v wanted=%v",sample.path,got,sample.allow)
  }
 }
}

func TestFIReplacementConfirmationExact(t *testing.T){
 for _,v:=range []struct{input string;allowed bool}{
  {"REPLACE",true},
  {"WRITEOVER FI",false},
  {"WRITEOVER",false},
  {"replace",false},
  {" REPLACE",false},
  {"REPLACE ",false},
  {"YES",false},
  {"",false},
 }{
  if got:=fiReplacementConfirmed(v.input);got!=v.allowed {
   t.Errorf("confirmation %q accepted=%t want=%t",v.input,got,v.allowed)
  }
 }
}
