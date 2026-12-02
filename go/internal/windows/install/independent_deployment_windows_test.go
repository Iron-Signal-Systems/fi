// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import (
 "bytes"
 "testing"
 "time"
 "github.com/Iron-Signal-Systems/fi/go/internal/config"
)

func TestIndependentDeploymentConfigurationBindsOnlyAtInstall(t *testing.T){
 proposal:=ConfigState{
  StorageLayout:config.IndependentStorageLayout,
  Path:`C:\ProgramData\FI\config\fi.conf`,
  CustodyRoot:`C:\ProgramData\FI\custody`,
  StateDir:`C:\ProgramData\FI\custody\collector\state`,
  SpoolDir:`C:\ProgramData\FI\custody\collector\spool`,
  StageDir:`C:\ProgramData\FI\custody\sender\stage`,
  USNCaptureDir:`C:\ProgramData\FI\custody\usn\capture`,
  GovernedRoots:[]string{`G:\FI-Test`},ReceiverAddress:"172.20.23.21:8443",ReceiverName:"receiver.iss.local",SourceID:"iss-fs-22b.iss.local",
  USNMode:"volume-source-v1",USNCaptureEvery:250*time.Millisecond,USNProcessingEvery:time.Second,USNObservationEvery:2*time.Second,
  USNCaptureMaxBytes:32<<30,USNCaptureMinFreeBytes:8<<30,USNObservationMaxObjectsPerSegment:1024,BaselineMaxCPUPercent:100,
 }
 v,err:=approval2OperationalConfigValue(proposal)
 if err!=nil{t.Fatal(err)}
 if v.Sender.GenerationInterval!=5*time.Minute{t.Fatal("independent sender must use five-minute generations")}
 if v.Spool.MaxBatchRecords!=250000{t.Fatal("independent spool must cap batches at 250000 records")}
 raw,err:=renderDeploymentOperationalConfig(v)
 if err!=nil{t.Fatal(err)}
 if _,err:=config.Parse(bytes.NewReader(raw));err==nil{t.Fatal("unbound proposal admitted as runtime")}
 v.Storage.IndependentWriters=config.IndependentWriterSettings{
  Server:"S-1-5-21-1-2-3-1001",Governed:"S-1-5-21-1-2-3-1002",USN:"S-1-5-21-1-2-3-1003",Sender:"S-1-5-21-1-2-3-1004",
 }
 encoded,err:=renderApproval2OperationalConfig(v)
 if err!=nil{t.Fatal(err)}
 installed,err:=config.Parse(bytes.NewReader(encoded))
 if err!=nil||!sameApproval2OperationalConfig(v,installed){t.Fatalf("bound runtime config did not round trip: %v",err)}
 if _,err:=config.ParseDeploymentProposal(bytes.NewReader(encoded));err==nil{t.Fatal("bound runtime config reused as fresh proposal")}
}

func TestIndependentFreshPlanRequiresAllEightAbsentAndCreated(t *testing.T){
 ids,err:=deriveInstallerIdentities("ISS-FS-22B","ISS",true)
 if err!=nil{t.Fatal(err)}
 r:=Report{Config:ConfigState{
  Presence:presenceAbsent,StorageLayout:config.IndependentStorageLayout,
  Path:`C:\ProgramData\FI\config\fi.conf`,CustodyRoot:`C:\ProgramData\FI\custody`,
  StateDir:`C:\ProgramData\FI\custody\collector\state`,SpoolDir:`C:\ProgramData\FI\custody\collector\spool`,
  StageDir:`C:\ProgramData\FI\custody\sender\stage`,USNCaptureDir:`C:\ProgramData\FI\custody\usn\capture`,
  GovernedRoots:[]string{`G:\FI-Test`},ReceiverAddress:"172.20.23.21:8443",ReceiverName:"receiver.iss.local",SourceID:"iss-fs-22b.iss.local",
  USNMode:"volume-source-v1",USNCaptureEvery:250*time.Millisecond,USNProcessingEvery:time.Second,USNObservationEvery:2*time.Second,
  USNCaptureMaxBytes:32<<30,USNCaptureMinFreeBytes:8<<30,USNObservationMaxObjectsPerSegment:1024,BaselineMaxCPUPercent:100,
 }}
 plan:=InstallPlan{Identities:ids}
 for _,c:=range approval2Server2016ServiceContracts(ids){
  r.Services=append(r.Services,ServiceState{Name:c.Name,Presence:presenceAbsent})
  plan.Actions=append(plan.Actions,PlanAction{Authority:"SCM",Action:planActionCreate,Target:c.Name})
 }
 if err:=validateIndependentFreshPlan(r,plan);err!=nil{t.Fatal(err)}
 last:=len(r.Services)-1
 r.Services[last].Presence=presencePresent
 if err:=validateIndependentFreshPlan(r,plan);err==nil{t.Fatal("retained service was accepted")}
 r.Services[last].Presence=presenceAbsent
 plan.Actions=plan.Actions[:len(plan.Actions)-1]
 if err:=validateIndependentFreshPlan(r,plan);err==nil{t.Fatal("omitted service creation accepted")}
}
