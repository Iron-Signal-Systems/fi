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
 want:=map[string]bool{"FICollector":true,"FIGovernedRootCollector":true,"FIGovernedObservationEngine":true,"FIUSNEngine":true,"FISecurityEngine":true,"FISender":true,"FIObjReader":true,"FIUSNReader":true,"FICRLRefresher":true,"FIRootConfigUpdater":true,"FIStorageAuthority":true}
 for _,name:=range overwriteServices{
  if !want[name]{t.Fatalf("unreviewed or duplicate retirement service: %s",name)}
  delete(want,name)
 }
 if len(want)!=0{t.Fatalf("fresh reset does not retire all reviewed FI services: %v",want)}
}

func TestFIWriteoverDiagnosticOnlyRollbackIsFresh(t *testing.T){
 programData:=t.TempDir()
 t.Setenv("ProgramData",programData)
 dataRoot:=filepath.Join(programData,"FI")
 logs:=filepath.Join(dataRoot,"install")
 if err:=os.MkdirAll(logs,0700);err!=nil{t.Fatal(err)}
 for _,name:=range []string{
  "install.log","install-20261129T122227.534955000Z.json",
 }{
  if err:=os.WriteFile(filepath.Join(logs,name),[]byte("prior failed install"),0600);err!=nil{t.Fatal(err)}
 }
 present,err:=fiDataRootHasInstalledState(dataRoot)
 if err!=nil||present{t.Fatalf("verified diagnostic-only rollback must be fresh, present=%v error=%v",present,err)}
 if _,err:=os.Stat(filepath.Join(logs,"install.log"));err!=nil{
  t.Fatalf("rollback classification must preserve diagnostic evidence: %v",err)
 }
 if _,err:=os.Stat(filepath.Join(dataRoot,"state"));!os.IsNotExist(err){
  t.Fatalf("classification must not create FI state, got %v",err)
 }
}

func TestFIWriteoverIncompleteRollbackFailsClosed(t *testing.T){
 for _,tc:=range []struct{
  name,extra string
  inLog bool
 }{
  {"orphan configuration","config",false},
  {"orphan capture","usn-capture",false},
  {"unknown top-level content","unrelated",false},
  {"unknown install artifact","unexpected.bin",true},
 }{
  t.Run(tc.name,func(t *testing.T){
   programData:=t.TempDir()
   t.Setenv("ProgramData",programData)
   dataRoot:=filepath.Join(programData,"FI")
   logs:=filepath.Join(dataRoot,"install")
   if err:=os.MkdirAll(logs,0700);err!=nil{t.Fatal(err)}
   if err:=os.WriteFile(filepath.Join(logs,"install.log"),[]byte("prior failure"),0600);err!=nil{t.Fatal(err)}
   extraPath:=filepath.Join(dataRoot,tc.extra)
   if tc.inLog{
    extraPath=filepath.Join(logs,tc.extra)
    if err:=os.WriteFile(extraPath,[]byte("unexpected"),0600);err!=nil{t.Fatal(err)}
   }else if err:=os.Mkdir(extraPath,0700);err!=nil{t.Fatal(err)}
   present,err:=fiDataRootHasInstalledState(dataRoot)
   if err==nil||present{t.Fatalf("incomplete FI rollback must block, present=%v err=%v",present,err)}
   if _,err:=os.Lstat(extraPath);err!=nil{t.Fatalf("unexpected state must be preserved for investigation: %v",err)}
  })
 }
}

func TestFIWriteoverExistingStateMustNotBeTreatedAsLogOnly(t *testing.T){
 programData:=t.TempDir()
 t.Setenv("ProgramData",programData)
 dataRoot:=filepath.Join(programData,"FI")
 state:=filepath.Join(dataRoot,"state")
 if err:=os.MkdirAll(state,0700);err!=nil{t.Fatal(err)}
 present,err:=fiDataRootHasInstalledState(dataRoot)
 if err!=nil||!present{t.Fatalf("FI state requires installed-state preflight, present=%v err=%v",present,err)}
}

func TestFIv1ReplacementRequiresNewExplicitConfigNotRetiredDevConfig(t *testing.T){
 old:=`C:\ProgramData\FI\config\fi.conf`
 for _,candidate:=range []string{""," ","  "+old,`c:\programdata\fi\config\FI.CONF`,`fi.conf`} {
  if selected,err:=selectFreshReplacementConfig(candidate,old);err==nil{
   t.Fatalf("FI reused retired or ambiguous config %q as new first-release config %q",candidate,selected)
  }
 }
 fresh:=`C:\FI-v1-first-release.conf`
 selected,err:=selectFreshReplacementConfig(fresh,old)
 if err!=nil||selected!=fresh{
  t.Fatalf("explicit first-release FI v1 config rejected: path=%q error=%v",selected,err)
 }
}


func TestFIv1ReplacementRetiresEntireOwnedSingleCustodyRoot(t *testing.T){
 old:=config.Config{Storage:config.StorageSettings{
  CustodyRoot:`D:\FI\custody`,
  USNCaptureDir:`D:\FI\custody\volumes`,
  SpoolDir:`D:\FI\custody\spool`,
  StageDir:`D:\FI\custody\stage`,
  StateDir:`D:\FI\custody\state`,
 }}
 dirs,err:=writeoverOwnedTrees(`C:\ProgramData\FI`,`C:\Program Files\FI`,old,[]string{`G:\FI-Test`})
 if err!=nil{t.Fatal(err)}
 if len(dirs)!=3{
  t.Fatalf("FI first-release reset left part of the original custody tree behind: %v",dirs)
 }
 foundCustody:=false
 for _,path:=range dirs{
  if strings.EqualFold(path,old.Storage.CustodyRoot){foundCustody=true}
  if nestedFIPath(path,`G:\FI-Test`)||nestedFIPath(`G:\FI-Test`,path){
   t.Fatalf("FI first-release reset would erase governed-root data: %s",path)
  }
 }
 if !foundCustody{t.Fatalf("FI v1 root itself was never scheduled for cleanup: %v",dirs)}
 old.Storage.CustodyRoot=`G:\FI-Test\FI\custody`
 if _,err:=writeoverOwnedTrees(`C:\ProgramData\FI`,`C:\Program Files\FI`,old,[]string{`G:\FI-Test`});err==nil{
  t.Fatal("FI attempted to delete governed data through a custody-root alias")
 }
}

func TestFIv1FreshReplacementArchivesProtectedCustodyWithoutChildDeletion(t *testing.T){
 temp:=t.TempDir()
 dataRoot:=filepath.Join(temp,"FI")
 programRoot:=filepath.Join(temp,"programs","FI")
 for _,p:=range []string{dataRoot,programRoot}{
  if err:=os.MkdirAll(filepath.Join(p,"custody","locked"),0700);err!=nil{t.Fatal(err)}
  if err:=os.WriteFile(filepath.Join(p,"custody","locked","batch.open"),[]byte("original custody bytes"),0600);err!=nil{t.Fatal(err)}
 }
 archived,err:=archiveFIOnlyTrees([]string{programRoot,dataRoot})
 if err!=nil{t.Fatalf("same-volume archival failed: %v",err)}
 if len(archived)!=2{t.Fatalf("lost FI root during archival: %+v",archived)}
 for _,entry:=range archived{
  if filepath.Dir(entry.From)!=filepath.Dir(entry.To){
   t.Fatalf("archive changed volume/parent: %+v",entry)
  }
  if _,err:=os.Stat(entry.From);!os.IsNotExist(err){
   t.Fatalf("old root was not retired: %s: %v",entry.From,err)
  }
  contents,err:=os.ReadFile(filepath.Join(entry.To,"custody","locked","batch.open"))
  if err!=nil||string(contents)!="original custody bytes"{
   t.Fatalf("retained custody was altered or deleted: %q: %v",contents,err)
  }
 }
}

func TestFIv1FreshReplacementArchivePreflightRejectsForeignRootWithoutMovingAnything(t *testing.T){
 temp:=t.TempDir()
 dataRoot:=filepath.Join(temp,"FI")
 foreign:=filepath.Join(temp,"Unrelated")
 for _,p:=range []string{dataRoot,foreign}{
  if err:=os.MkdirAll(p,0700);err!=nil{t.Fatal(err)}
 }
 if _,err:=archiveFIOnlyTrees([]string{dataRoot,foreign});err==nil{
  t.Fatal("foreign root was accepted for FI-only archival")
 }
 if _,err:=os.Stat(dataRoot);err!=nil{
  t.Fatalf("FI data root moved before full preflight: %v",err)
 }
 if _,err:=os.Stat(foreign);err!=nil{
  t.Fatalf("unowned directory was affected: %v",err)
 }
}

 
// Regression: 22B previously quarantined the original spool while leaving
// outstanding publication intents and USN processing cursors. A full v1
// REPLACE must retire ALL of these together, preserving bytes as evidence
// outside the new active FI custody epoch, not reconcile them into it.
func TestFIv1FreshReplaceQuarantinedSpoolAndSourceIntentBoundary(t *testing.T) {
 tmp:=t.TempDir()
 dataRoot:=filepath.Join(tmp,"FI")
 programRoot:=filepath.Join(tmp,"Programs","FI")
 evidence:=map[string]string{
  filepath.Join("custody","spool.pre-reset-20261130T205813Z","signed-batch"): "old signed spool",
  filepath.Join("custody","spool","new-test-batch"): "active spool",
  filepath.Join("custody","state","publishing-batch-old"): "ambiguous publication",
  filepath.Join("custody","state","source-cursor"): "old processed USN",
  filepath.Join("custody","volumes","source-segment"): "old raw USN",
  filepath.Join("custody","stage","generations.pre-reset-20261130T205813Z","generation"): "old stage",
  filepath.Join("config","fi.conf"): "old config",
 }
 for rel,payload:=range evidence{
  path:=filepath.Join(dataRoot,rel)
  if err:=os.MkdirAll(filepath.Dir(path),0700);err!=nil{t.Fatal(err)}
  if err:=os.WriteFile(path,[]byte(payload),0600);err!=nil{t.Fatal(err)}
 }
 if err:=os.MkdirAll(programRoot,0700);err!=nil{t.Fatal(err)}
 originals:=[]string{dataRoot,programRoot}
 archived,err:=archiveFIOnlyTrees(originals)
 if err!=nil{t.Fatal(err)}
 if err:=verifyFreshFIArchiveBoundary(originals,archived);err!=nil{t.Fatalf("clean FI replacement epoch not verified: %v",err)}
 for _,entry:=range archived{
  if strings.EqualFold(entry.From,dataRoot){
   for rel,oldPayload:=range evidence{
    preserved,err:=os.ReadFile(filepath.Join(entry.To,rel))
    if err!=nil||string(preserved)!=oldPayload{
     t.Errorf("old FI evidence %q not preserved: %q, %v",rel,preserved,err)
    }
   }
  }
 }
 // A surviving/reintroduced source directory is never an empty epoch.
 if err:=os.MkdirAll(dataRoot,0700);err!=nil{t.Fatal(err)}
 if err:=verifyFreshFIArchiveBoundary(originals,archived);err==nil{
  t.Fatal("fresh epoch accepted with old/reintroduced active FI custody root")
 }
 if err:=os.Remove(dataRoot);err!=nil{t.Fatal(err)}
 if err:=os.Rename(archived[0].To,archived[0].To+"-moved");err!=nil{t.Fatal(err)}
 if err:=verifyFreshFIArchiveBoundary(originals,archived);err==nil{
  t.Fatal("fresh epoch accepted with missing original archive")
 }
}

func TestFIv1FreshReplaceBoundaryRejectsIncorrectArchiveManifest(t *testing.T){
 root:=filepath.Join(t.TempDir(),"FI")
 if err:=os.MkdirAll(root,0700);err!=nil{t.Fatal(err)}
 archived,err:=archiveFIOnlyTrees([]string{root})
 if err!=nil{t.Fatal(err)}
 if err:=verifyFreshFIArchiveBoundary([]string{root},nil);err==nil{
  t.Fatal("missing archival manifest accepted")
 }
 if err:=verifyFreshFIArchiveBoundary([]string{root},append(archived,archived[0]));err==nil{
  t.Fatal("duplicate archival manifest accepted")
 }
 mismatched:=[]fiRetainedTree{{From:root,To:root+"-outside"}}
 if err:=verifyFreshFIArchiveBoundary([]string{root},mismatched);err==nil{
  t.Fatal("non-retained/foreign archive target accepted")
 }
}

func TestFIReplacementRejectsDetachedRuntimeWorkers(t *testing.T){
 active:=[]string{
  "fi-collector.exe","fi-usn-reader.exe","fi-obj-reader.exe",
  "fi-sender.exe","fi-crl-refresher.exe","fi-root-config-updater.exe",
  "fi-root-evaluation.exe","fi-governed-root-collector.exe","fi-server-baseline.exe","fi-volume-inventory.exe",
  "FI-SERVER-BASELINE.EXE",
 }
 for _,name:=range active{
  if !isFIReplacementRuntimeProcess(name){
   t.Errorf("active FI process %q escaped REPLACE inventory",name)
  }
 }
 for _,name:=range []string{"","svchost.exe","powershell.exe","fi-install.exe","explorer.exe","fi-collector.exe.old"}{
  if isFIReplacementRuntimeProcess(name){
   t.Errorf("unrelated/installer process %q blocked REPLACE",name)
  }
 }
}

func TestRetiredBoundedFIIncludesEveryVolumeAndPool(t *testing.T){
 raw:=`version_id: 1.1
governed_root: G:\FI-Test
storage.custody_root = C:\ProgramData\FI\custody
storage.spool_dir = C:\ProgramData\FI\custody\collector\spool
storage.stage_dir = G:\FI-Pool
storage.state_dir = C:\ProgramData\FI\custody\collector\state
storage.usn_capture_dir = C:\ProgramData\FI\custody\usn\capture
storage.security_writer_sid = S-1-5-21-100-200-300-400
storage.governed_observation_writer_sid = S-1-5-21-100-200-300-401
storage.working.rollover_multiplier = 3
storage.volume.C.root = C:\ProgramData\FI\custody
storage.volume.C.rollover_size = 500000
storage.volume.C.min_free = 100000
storage.volume.G.root = G:\FI-Work
storage.volume.G.rollover_size = 500000
storage.volume.G.min_free = 100000
sender.pool.path = G:\FI-Pool
`
 p:=filepath.Join(t.TempDir(),"fi.conf")
 if err:=os.WriteFile(p,[]byte(raw),0600);err!=nil{t.Fatal(err)}
 old,err:=readRetiredFIOwnership(p);if err!=nil{t.Fatal(err)}
 dirs,err:=writeoverOwnedTrees(`C:\ProgramData\FI`,`C:\Program Files\FI`,old,old.GovernedRoots);if err!=nil{t.Fatal(err)}
 if len(dirs)!=4{t.Fatalf("expected data, program, working and pool roots: %v",dirs)}
 if overwriteServices[len(overwriteServices)-1]!="FIStorageAuthority"{t.Fatal("authority must retire after clients")}

 // Regression for replacing the actual independent-capacity 22B layout.
 // Every current numeric setting must be ignored by ownership discovery,
 // not passed to filepath.IsAbs or imported as a runtime policy.
 for _,producer:=range []string{"collector","governed","usn","security","governed_observation"}{
  for _,field:=range []string{"rollover_size","rollover_multiplier","transaction_headroom","processing_headroom"}{
   value:="524288000"
   if field=="rollover_multiplier"{value="3"}
   if field=="processing_headroom"{value="0";if producer=="security"{value="134217728"}}
   raw+="storage.producer."+producer+"."+field+" = "+value+"\n"
  }
 }
 if err:=os.WriteFile(p,[]byte(raw),0600);err!=nil{t.Fatal(err)}
 old,err=readRetiredFIOwnership(p)
 if err!=nil{t.Fatalf("independent producer ownership discovery: %v",err)}
 if old.BoundedStorage.IndependentProducerCapacityConfigured(){t.Fatal("retired runtime policies were imported")}
 dirs,err=writeoverOwnedTrees(`C:\ProgramData\FI`,`C:\Program Files\FI`,old,old.GovernedRoots)
 if err!=nil{t.Fatal(err)}
 want:=map[string]bool{`C:\ProgramData\FI`:true,`C:\Program Files\FI`:true,`G:\FI-Work`:true,`G:\FI-Pool`:true}
 for _,dir:=range dirs{
  if !want[dir]{t.Fatalf("unexpected or duplicate archival root: %q",dir)}
  delete(want,dir)
 }
 if len(want)!=0{t.Fatalf("missing archival roots: %v",want)}
 for _,extra:=range []string{
  "storage.producer.collector.rollover_size = 1",
  "storage.producer.collector.root = G:\\Unrelated",
  "storage.producer.governed_observation.root = G:\\Unrelated",
  "storage.producer.governed_observation.rollover_size = 1",
  "storage.governed_observation_writer_sid = S-1-5-21-100-200-300-402",
  "storage.producer.unknown.rollover_size = 1",
  "storage.producer.usn.rollover_size.extra = 1",
  "storage.producer.security = 1",
 }{
  if err:=os.WriteFile(p,[]byte(raw+extra+"\n"),0600);err!=nil{t.Fatal(err)}
  if _,err:=readRetiredFIOwnership(p);err==nil{t.Fatalf("unknown or duplicate retired producer key accepted: %s",extra)}
 }
}

func TestFreshArchiveBoundaryRejectsSameNameReplacement(t *testing.T){
 root:=filepath.Join(t.TempDir(),"FI")
 if err:=os.Mkdir(root,0700);err!=nil{t.Fatal(err)}
 archived,err:=archiveFIOnlyTrees([]string{root})
 if err!=nil{t.Fatal(err)}
 if err:=verifyFreshFIArchiveBoundary([]string{root},archived);err!=nil{t.Fatal(err)}
 if archived[0].Identity.FileIndex==0{t.Fatal("archive has no native identity")}
 // Preserve the actual original, then create another directory under its
 // exact retained name. A valid name must not replace native ownership.
 if err:=os.Rename(archived[0].To,archived[0].To+"-original");err!=nil{t.Fatal(err)}
 if err:=os.Mkdir(archived[0].To,0700);err!=nil{t.Fatal(err)}
 if err:=verifyFreshFIArchiveBoundary([]string{root},archived);err==nil{t.Fatal("same-name substitute accepted as retained FI evidence")}
}

func TestRetiredFiveProducerObservationSIDMustBeAnAuthorityNotAPath(t *testing.T){
 raw:=`version_id: 1.1
 governed_root: G:\FI-Test
 storage.spool_dir = C:\ProgramData\FI\custody\collector\spool
 storage.stage_dir = C:\ProgramData\FI\custody\sender\stage
 storage.state_dir = C:\ProgramData\FI\custody\collector\state
 storage.usn_capture_dir = C:\ProgramData\FI\custody\usn\capture
 storage.governed_observation_writer_sid = G:\Unrelated
 `
 path:=filepath.Join(t.TempDir(),"fi.conf")
 if err:=os.WriteFile(path,[]byte(raw),0600);err!=nil{t.Fatal(err)}
 if _,err:=readRetiredFIOwnership(path);err==nil{t.Fatal("observation writer path accepted as authority")}
}
