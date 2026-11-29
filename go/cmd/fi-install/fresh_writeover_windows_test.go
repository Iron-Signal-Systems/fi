// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
//go:build windows

package main

import (
 "os"
 "path/filepath"
 "strings"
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

func TestRetiredFIResetDoesNotLoadObsoleteBaselineConfig(t *testing.T){
 const retired=`version_id: 1.1
governed_root: G:\FI-Test
collector.usn_mode = volume-source-v1
storage.spool_dir = C:\ProgramData\FI\spool
storage.stage_dir = C:\ProgramData\FI\transport-v2-drain\stage
storage.state_dir = C:\ProgramData\FI\state
storage.usn_capture_dir = C:\ProgramData\FI\usn-capture
`
 if _,err:=config.Parse(strings.NewReader(retired));err==nil{
  t.Fatal("old runtime config unexpectedly satisfies required baseline fields")
 }
 read:=func(raw string)(config.Config,error){
  path:=filepath.Join(t.TempDir(),"retired.conf")
  if err:=os.WriteFile(path,[]byte(raw),0600);err!=nil{t.Fatal(err)}
  return readRetiredFIOwnership(path)
 }
 old,err:=read(retired)
 if err!=nil{t.Fatalf("safe reset inventory rejected old dev config: %v",err)}
 if len(old.GovernedRoots)!=1||old.GovernedRoots[0]!=`G:\FI-Test`{
  t.Fatalf("incorrect retired roots: %v",old.GovernedRoots)
 }
 dirs,err:=writeoverOwnedTrees(`C:\ProgramData\FI`,`C:\Program Files\FI`,old,old.GovernedRoots)
 if err!=nil{t.Fatal(err)}
 if len(dirs)!=2{t.Fatalf("expected precisely two owned trees, got %v",dirs)}
 for name,raw:=range map[string]string{
  "unknown storage":retired+"storage.extra_dir = C:\\ProgramData\\FI\\extra\n",
  "incomplete inventory":strings.Replace(retired,"storage.state_dir = C:\\ProgramData\\FI\\state\n","",1),
  "unowned path":strings.Replace(retired,`C:\ProgramData\FI\spool`,`G:\Unrelated`,1),
  "governed overlap":strings.Replace(retired,`C:\ProgramData\FI\spool`,`G:\FI-Test\FI\spool`,1),
 }{
  broken,err:=read(raw)
  if err==nil{
   _,err=writeoverOwnedTrees(`C:\ProgramData\FI`,`C:\Program Files\FI`,broken,broken.GovernedRoots)
  }
  if err==nil{t.Errorf("%s: unsafe or incomplete inventory accepted",name)}
 }
 if len(overwriteServices)!=6{t.Fatalf("fresh reset must retire all six FI services: %v",overwriteServices)}
}
