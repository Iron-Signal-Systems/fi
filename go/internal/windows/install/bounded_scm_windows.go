// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import(
 "errors"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/windows/storagebroker"
 "golang.org/x/sys/windows"
 "golang.org/x/sys/windows/svc/mgr"
)

const boundedAuthorityName=storagebroker.AuthorityServiceName

func boundedWriterService(name string)bool{
 switch name{case "FICollector","FIGovernedRootCollector","FIGovernedObservationEngine","FIUSNEngine","FISecurityEngine","FISender":return true}
 return false
}
func isFIBuiltinService(name string)bool{return name=="FIRootConfigUpdater"||name==boundedAuthorityName}
func boundedAuthorityContract()approval2ServiceContract{
 return approval2ServiceContract{Account:"LocalSystem",Args:[]string{"-storage-authority-service"},DisplayName:"FI Storage Authority",Executable:`C:\Program Files\FI\fi-collector.exe`,Name:boundedAuthorityName,Path:`"C:\Program Files\FI\fi-collector.exe" -storage-authority-service`,SIDType:windows.SERVICE_SID_TYPE_UNRESTRICTED,StartType:mgr.StartAutomatic}
}
func sameSCMDependencies(a,b []string)bool{
 if len(a)!=len(b){return false}
 for i:=range a{if !strings.EqualFold(a[i],b[i]){return false}}
 return true
}
func approval2ConfiguredServiceContracts(ids DesiredFIIdentities,bounded,crl bool)([]approval2ServiceContract,error){
 contracts:=approval2Server2016ServiceContracts(ids)
 for i:=range contracts{if crl&&contracts[i].Name=="FICRLRefresher"{contracts[i].SIDType=windows.SERVICE_SID_TYPE_UNRESTRICTED}}
 if ids.GovernedObservation.Account!=""&&(!bounded||!ids.Independent||ids.Security.Account==""){return nil,errors.New("FI governed observation requires bounded independent identities")}
 if !bounded{return contracts,nil}
 if !ids.Independent||ids.Security.Account==""{return nil,errors.New("FI bounded SCM requires independent four-producer identities")}
 count:=0
 for i:=range contracts{
  c:=&contracts[i]
  if !boundedWriterService(c.Name){continue}
  cfg,err:=storagebroker.WriterSCMConfig(c.Name,mgr.Config{ServiceType:windows.SERVICE_WIN32_OWN_PROCESS,SidType:c.SIDType})
  if err!=nil{return nil,err}
  c.Dependencies=cfg.Dependencies
  c.SIDType=cfg.SidType
  count++
 }
 expected:=5
 if ids.GovernedObservation.Account!=""{expected++}
 if count!=expected{return nil,errors.New("FI bounded SCM writer inventory incomplete")}
 return append([]approval2ServiceContract{boundedAuthorityContract()},contracts...),nil
}
