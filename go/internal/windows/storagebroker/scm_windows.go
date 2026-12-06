// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "errors"
 "fmt"
 "strings"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"

 "golang.org/x/sys/windows"
 "golang.org/x/sys/windows/svc/mgr"
)

// WriterSCMConfig is the bounded-only SCM contract. The existing independent
// service inventory is untouched until the fresh bounded installer selects
// this contract. No CRL, privileged reader or root publisher dependency is
// added. Preserve any unrelated reviewed dependencies; reject duplicates,
// self-dependencies and load-order group aliases.
func WriterSCMConfig(role string, prior mgr.Config)(mgr.Config,error){
 if !validClientService(role){return mgr.Config{},errors.New("FI bounded SCM role is not a custody writer")}
 if prior.ServiceType!=windows.SERVICE_WIN32_OWN_PROCESS{return mgr.Config{},errors.New("FI bounded writer requires its own service process")}
 seen:=map[string]bool{}
 deps:=make([]string,0,len(prior.Dependencies)+1)
 for _,dep:=range prior.Dependencies{
  key:=strings.ToLower(dep)
  if dep==""||strings.TrimSpace(dep)!=dep||strings.HasPrefix(dep,"+")||strings.EqualFold(dep,role)||seen[key]{return mgr.Config{},errors.New("FI bounded SCM dependency invalid")}
  // Writers must not depend on one another. The storage authority is
  // a control-plane dependency only, not an evidence production barrier.
  for _,peer:=range append(append([]string(nil),storageWriterRoles[:]...),observationWriterRole){if strings.EqualFold(dep,peer){return mgr.Config{},errors.New("FI custody writers cannot depend on each other")}}
  seen[key]=true
  deps=append(deps,dep)
 }
 if !seen[strings.ToLower(AuthorityServiceName)]{deps=append(deps,AuthorityServiceName)}
 prior.Dependencies=deps
 prior.SidType=windows.SERVICE_SID_TYPE_UNRESTRICTED
 return prior,nil
}

func verifyWriterSCMConfig(role string,c mgr.Config)error{
 desired,err:=WriterSCMConfig(role,c)
 if err!=nil{return err}
 if c.SidType!=desired.SidType||len(c.Dependencies)!=len(desired.Dependencies){
  return fmt.Errorf("FI bounded writer %s lacks storage authority dependency or enabled service SID",role)
 }
 return nil
}

func verifyAuthoritySCMConfig(c mgr.Config)error{
 if c.ServiceType!=windows.SERVICE_WIN32_OWN_PROCESS||
  !strings.EqualFold(c.ServiceStartName,"LocalSystem")||
  c.SidType!=windows.SERVICE_SID_TYPE_UNRESTRICTED||
  len(c.Dependencies)!=0||c.StartType!=mgr.StartAutomatic{
  return errors.New("FI storage authority SCM configuration differs from dedicated independent LocalSystem contract")
 }
 return nil
}

func verifyStorageSCMContracts(query func(string)(mgr.Config,error))error{
 return verifyStorageSCMRoles(query,storageWriterRoles[:])
}
func verifyStorageSCMRoles(query func(string)(mgr.Config,error),roles []string)error{
 c,err:=query(AuthorityServiceName)
 if err!=nil{return err}
 if err:=verifyAuthoritySCMConfig(c);err!=nil{return err}
 for _,role:=range roles{
  c,err:=query(role)
  if err!=nil{return err}
  if err:=verifyWriterSCMConfig(role,c);err!=nil{return err}
 }
 return nil
}

// VerifyStorageSCMContracts reads the actual SCM configuration. It is
// required before and after exclusive inventory, not just at installation.
func VerifyStorageSCMContracts()error{
 return verifyInstalledStorageSCMRoles(storageWriterRoles[:])
}
// Fresh activation must verify the entire installed writer inventory.
func VerifyStorageSCMContractsForPlacement(p ficustody.BoundedPlacement)error{
 return verifyInstalledStorageSCMRoles(writerRolesForPlacement(p))
}
func verifyInstalledStorageSCMRoles(roles []string)error{
 manager,err:=mgr.Connect()
 if err!=nil{return err}
 defer manager.Disconnect()
 return verifyStorageSCMRoles(func(name string)(mgr.Config,error){
  service,err:=manager.OpenService(name)
  if err!=nil{return mgr.Config{},err}
  c,err:=service.Config()
  return c,errors.Join(err,service.Close())
 },roles)
}
