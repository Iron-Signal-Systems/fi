// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import (
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/supportingstate"
 "golang.org/x/sys/windows"
)

func boundedFreshFixture(t *testing.T)(ficustody.BoundedPlacement,IndependentFIIdentities,map[string]string){
 t.Helper()
 // Canonicalize hosted runner TEMP, which can use an 8.3 path.
 base:=t.TempDir()
 wide,err:=windows.UTF16PtrFromString(base);if err!=nil{t.Fatal(err)}
 h,err:=windows.CreateFile(wide,windows.FILE_READ_ATTRIBUTES,windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,nil,windows.OPEN_EXISTING,windows.FILE_FLAG_BACKUP_SEMANTICS,0)
 if err!=nil{t.Fatal(err)}
 buf:=make([]uint16,32768)
 n,err:=windows.GetFinalPathNameByHandle(h,&buf[0],uint32(len(buf)),0)
 if err!=nil||n==0||n>=uint32(len(buf)){_ =windows.CloseHandle(h);t.Fatalf("long path: %d %v",n,err)}
 base=strings.TrimPrefix(windows.UTF16ToString(buf[:n]),`\\?\`)
 n,err=windows.GetFinalPathNameByHandle(h,&buf[0],uint32(len(buf)),1)
 _=windows.CloseHandle(h)
 if err!=nil||n==0||n>=uint32(len(buf)){t.Fatalf("native path: %d %v",n,err)}
 native:=windows.UTF16ToString(buf[:n])
 end:=strings.Index(native,`}\`)
 if end<0{t.Fatal("missing volume GUID")}
 drive:=strings.ToUpper(base[:1])
 root:=filepath.Join(base,"work")
 pool:=ficustody.BoundedRootSpec{Role:ficustody.BoundedSenderPool,Drive:drive,Path:filepath.Join(base,"pool"),MaxBytes:10000,MinFreeBytes:1}
 p,err:=ficustody.PlanBoundedPlacement(root,[]ficustody.BoundedRootSpec{{Role:ficustody.BoundedWorkingRoot,Drive:drive,Path:root,MaxBytes:10000,MinFreeBytes:1}},pool,[]string{drive},[]string{drive})
 if err!=nil{t.Fatal(err)}
 var ids IndependentFIIdentities
 ids.Server.SID="S-1-5-21-111111111-222222222-333333333-1001"
 ids.Governed.SID="S-1-5-21-111111111-222222222-333333333-1002"
 ids.Source.SID="S-1-5-21-111111111-222222222-333333333-1003"
 ids.Sender.SID="S-1-5-21-111111111-222222222-333333333-1004"
 ids.Security.SID="S-1-5-21-111111111-222222222-333333333-1005"
 return p,ids,map[string]string{drive:strings.ToLower(native[:end+2])}
}
func TestBoundedFreshRejectsExistingPoolBeforeWorkingMutation(t *testing.T){
 p,ids,guids:=boundedFreshFixture(t)
 if err:=os.Mkdir(p.SenderPool.Path,0700);err!=nil{t.Fatal(err)}
 sentinel:=filepath.Join(p.SenderPool.Path,"evidence")
 if err:=os.WriteFile(sentinel,[]byte("keep"),0600);err!=nil{t.Fatal(err)}
 if _,_,err:=provisionBoundedFreshCustody(p,ids,"test-source",guids);err==nil{t.Fatal("existing pool adopted")}
 if _,err:=os.Lstat(p.Anchor);!os.IsNotExist(err){t.Fatal("working root mutated before pool preflight")}
 raw,err:=os.ReadFile(sentinel);if err!=nil||string(raw)!="keep"{t.Fatal("existing evidence changed")}
}
func TestBoundedFreshNativeProvisionAndRollback(t *testing.T){
 if !windows.GetCurrentProcessToken().IsElevated(){
  if os.Getenv("GITHUB_ACTIONS")=="true"{t.Fatal("native bounded installer requires elevation")}
  t.Skip("native installer requires elevation")
 }
 p,ids,guids:=boundedFreshFixture(t)
 witnesses,rollback,err:=provisionBoundedFreshCustody(p,ids,"test-source",guids)
 if err!=nil{t.Fatal(err)}
 plan,err:=ficustody.BoundedInstallPlan(p,ids.Writers())
 if err!=nil||len(witnesses)!=len(plan)||rollback==nil{t.Fatalf("incomplete installation: %v",err)}
 if _,err:=os.Stat(filepath.Join(p.Anchor,"security","capture","anchor.json"));err!=nil{t.Fatal(err)}
 if _,err:=os.Lstat(filepath.Join(p.Anchor,"sender","stage"));!os.IsNotExist(err){t.Fatal("legacy stage created")}
 if err:=verifyBoundedConfigCustodyPlacement(p,ids.Writers(),guids);err!=nil{t.Fatalf("bounded post-provision ACL verification: %v",err)}
 wrong:=map[string]string{p.Anchor[:1]:`\\?\volume{00000000-0000-0000-0000-000000000000}\`}
 if err:=verifyBoundedConfigCustodyPlacement(p,ids.Writers(),wrong);err==nil{t.Fatal("wrong source volume admitted")}
 if err:=rollback();err!=nil{t.Fatal(err)}
 for _,root:=range []string{p.Anchor,p.SenderPool.Path}{if _,err:=os.Lstat(root);!os.IsNotExist(err){t.Fatalf("transaction root retained: %s %v",root,err)}}
}

func TestBoundedFreshSupportingSeedRollback(t *testing.T){
 if !windows.GetCurrentProcessToken().IsElevated(){
  if os.Getenv("GITHUB_ACTIONS")=="true"{t.Fatal("native bounded installer requires elevation")}
  t.Skip("native installer requires elevation")
 }
 p,ids,guids:=boundedFreshFixture(t)
 var report Report
 report.Host.Computer="FS"
 report.Host.DomainDNS="example.local"
 report.AD.ComputerSID="S-1-5-21-111111111-222222222-333333333-2000"
 seed,err:=freshSupportingSIDSeed(report,ids)
 if err!=nil{t.Fatal(err)}
 _,rollback,err:=provisionBoundedFreshCustodyWithSeed(p,ids,"test-source",guids,&seed)
 if err!=nil{t.Fatal(err)}
 lane,err:=p.Lane(p.Anchor[:1],ficustody.ServerProducer)
 if err!=nil{t.Fatal(err)}
 path:=filepath.Join(lane.Producer.State,supportingstate.DefaultStateFileName)
 actual,err:=supportingstate.LoadAccounted(path)
 if err!=nil||actual.DomainSIDPrefix!=seed.DomainSIDPrefix||len(actual.RelevantSIDs)!=0{t.Fatal("seed readback",err)}
 if err:=rollback();err!=nil{t.Fatal(err)}
 if _,err:=os.Lstat(p.Anchor);!os.IsNotExist(err){t.Fatal("seed prevented exact rollback")}
 report.AD.ComputerSID="S-1-5-21-1-2-3-2000"
 if _,err:=freshSupportingSIDSeed(report,ids);err==nil{t.Fatal("foreign domain seed admitted")}
}

func TestBoundedACLDiscoveryOmitsOnlyLegacyCustodyTargets(t *testing.T){
 c:=ConfigState{Path:`C:\ProgramData\FI\config\fi.conf`,StorageLayout:"independent-v1",USNMode:"volume-source-v1",
  CustodyRoot:`C:\ProgramData\FI\custody`,StageDir:`C:\ProgramData\FI\custody\sender\stage`,
  SpoolDir:`C:\ProgramData\FI\custody\collector\spool`,StateDir:`C:\ProgramData\FI\custody\collector\state`,
  USNCaptureDir:`C:\ProgramData\FI\custody\usn\capture`}
 legacy:=plannedACLTargets(Report{Config:c})
 c.BoundedStorage=config.BoundedStorageSettings{WorkingMultiplier:3}
 bounded:=plannedACLTargets(Report{Config:c})
 if len(legacy)-len(bounded)!=8{t.Fatalf("unexpected ACL target delta: legacy=%d bounded=%d",len(legacy),len(bounded))}
 for _,target:=range bounded{
  if strings.EqualFold(target.Path,c.CustodyRoot)||strings.HasPrefix(strings.ToLower(target.Path),strings.ToLower(c.CustodyRoot)+"\\"){t.Fatalf("legacy custody target retained: %s",target.Path)}
 }
 for _,label:=range []string{"FI config directory","FI program directory",privilegedAuditDirectoryACLLabel,"FI CRL active file","FI CRL refresher trust config file"}{
  found:=false
  for _,target:=range bounded{if target.Label==label{found=true}}
  if !found{t.Fatalf("non-custody security target removed: %s",label)}
 }
}

func TestBoundedStorageDiscoveryUsesPhysicalRootsNotLegacyStage(t *testing.T){
 p,_,_:=boundedFreshFixture(t)
 for _,root:=range []string{p.Anchor,p.SenderPool.Path}{
  if err:=os.Mkdir(root,0700);err!=nil{t.Fatal(err)}
 }
 report:=Report{Config:ConfigState{StorageLayout:"independent-v1",USNMode:"volume-source-v1",
  CustodyRoot:p.Anchor,StageDir:filepath.Join(p.Anchor,"sender","stage"),
  SpoolDir:filepath.Join(p.Anchor,"collector","spool"),StateDir:filepath.Join(p.Anchor,"collector","state"),
  USNCaptureDir:filepath.Join(p.Anchor,"usn","capture"),
  BoundedStorage:config.BoundedStorageSettings{WorkingMultiplier:3,
   Volumes:[]config.WorkingVolumeSettings{{Drive:p.Anchor[:1],Root:p.Anchor,RolloverSize:1<<20,MinFree:1}},
   PoolPath:p.SenderPool.Path,PoolMode:"size",PoolMaxSize:1<<20,DeliveryWorkers:4}}}
 discoverConfiguredStoragePaths(&report)
 if len(report.Checks)!=2{t.Fatalf("bounded discovery inspected obsolete paths: %+v",report.Checks)}
 for _,c:=range report.Checks{if c.Status!=checkPass{t.Fatalf("bounded root discovery failed: %+v",c)}}
 if err:=os.Remove(p.SenderPool.Path);err!=nil{t.Fatal(err)}
 report.Checks=nil
 discoverConfiguredStoragePaths(&report)
 check,ok:=findCheck(report,"FI bounded sender pool")
 if !ok||check.Status!=checkFail{t.Fatal("missing physical sender pool accepted")}
}

func TestFiveProducerBoundedNativeProvisionAndRollback(t *testing.T){
 if !windows.GetCurrentProcessToken().IsElevated(){
  if os.Getenv("GITHUB_ACTIONS")=="true"{t.Fatal("native five-producer installer requires elevation")}
  t.Skip("native installer requires elevation")
 }
 old,ids,guids:=boundedFreshFixture(t)
 drive:=old.Anchor[:1]
 p,err:=ficustody.PlanFiveProducerBoundedPlacement(old.Anchor,old.Working,old.SenderPool,[]string{drive},[]string{drive})
 if err!=nil{t.Fatal(err)}
 ids.GovernedObservation.SID="S-1-5-21-111111111-222222222-333333333-1006"
 witnesses,rollback,err:=provisionBoundedFreshCustody(p,ids,"test-source",guids)
 if err!=nil{t.Fatal(err)}
 if rollback==nil{t.Fatal("missing rollback")}
 defer func(){if err:=rollback();err!=nil{t.Error(err)}}()
 plan,err:=ficustody.BoundedInstallPlan(p,ids.Writers())
 if err!=nil||len(witnesses)!=len(plan){t.Fatalf("native five-producer membership: %d %d %v",len(witnesses),len(plan),err)}
 if err:=verifyBoundedConfigCustodyPlacement(p,ids.Writers(),guids);err!=nil{t.Fatal(err)}
 obs,err:=p.Lane(drive,ficustody.GovernedObservationProducer)
 if err!=nil{t.Fatal(err)}
 baseline,err:=p.Lane(drive,ficustody.GovernedProducer)
 if err!=nil{t.Fatal(err)}
 if obs.Producer.State==baseline.Producer.State||obs.Producer.Spool==baseline.Producer.Spool{t.Fatal("shared governed custody")}
 layout,err:=ficustody.NewFiveProducerWindowsLayout(p.Anchor)
 if err!=nil{t.Fatal(err)}
 for _,role:=range []ficustody.IndependentACLRole{ficustody.ACLProducerState,ficustody.ACLProducerSpool,ficustody.ACLSenderFrozen}{
  if _,err:=ficustody.InspectBoundedLeaf(layout,ids.Writers(),ficustody.GovernedObservationProducer,role);err!=nil{t.Fatal(role,err)}
 }
}
