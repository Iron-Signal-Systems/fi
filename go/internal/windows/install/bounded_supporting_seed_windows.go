// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import (
 "bytes"
 "encoding/json"
 "errors"
 "os"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/supportingstate"
 "golang.org/x/sys/windows"
)

type freshCustodySeed struct{path,sddl string;raw []byte}

// Both approved account and computer object must belong to the same
// AD domain. This initializes operational state, not customer evidence.
func freshSupportingSIDSeed(report Report,ids IndependentFIIdentities)(supportingstate.State,error){
 prefix,err:=freshAccountDomainPrefix(ids.Server.SID)
 if err!=nil{return supportingstate.State{},err}
 computerPrefix,err:=freshAccountDomainPrefix(report.AD.ComputerSID)
 if err!=nil||computerPrefix!=prefix{return supportingstate.State{},errors.New("FI supporting seed computer and server account domain differ")}
 host,domain:=report.Host.Computer,report.Host.DomainDNS
 if host==""||host==notKnown||domain==""||domain==notKnown||strings.TrimSpace(host)!=host||strings.TrimSpace(domain)!=domain{return supportingstate.State{},errors.New("FI supporting seed requires approved host and DNS domain")}
 return supportingstate.New(host,"",domain,prefix,nil)
}
func freshAccountDomainPrefix(s string)(string,error){
 sid,err:=windows.StringToSid(s)
 parts:=strings.Split(s,"-")
 if err!=nil||sid.String()!=s||len(parts)!=8||!strings.HasPrefix(s,"S-1-5-21-"){return "",errors.New("FI supporting seed requires canonical domain account SID")}
 return strings.Join(parts[:7],"-"),nil
}

func makeSupportingCustodySeed(stateDir string,sids ficustody.IndependentWriterSIDs,state supportingstate.State)(freshCustodySeed,error){
 if !filepath.IsAbs(stateDir)||len(state.RelevantSIDs)!=0{return freshCustodySeed{},errors.New("FI supporting fresh seed must be empty and volume-local")}
 if err:=supportingstate.Validate(state);err!=nil{return freshCustodySeed{},err}
 prefix,err:=freshAccountDomainPrefix(sids.Server)
 if err!=nil||prefix!=state.DomainSIDPrefix{return freshCustodySeed{},errors.New("FI supporting seed differs from server domain identity")}
 raw,err:=json.MarshalIndent(state,"","  ")
 if err!=nil{return freshCustodySeed{},err}
 acl,err:=ficustody.BoundedLeafSDDL(sids,ficustody.ServerProducer,ficustody.ACLProducerState)
 if err!=nil{return freshCustodySeed{},err}
 return freshCustodySeed{path:filepath.Join(stateDir,supportingstate.DefaultStateFileName),sddl:strings.ReplaceAll(acl,"OICI",""),raw:append(raw,'\n')},nil
}
func infoForFreshSeed(path string)os.FileInfo{info,_:=os.Lstat(path);return info}
func verifyFreshSupportingCustodySeed(seed freshCustodySeed)error{
 info,err:=os.Lstat(seed.path)
 if err!=nil{return err}
 if !info.Mode().IsRegular()||info.Size()!=int64(len(seed.raw)){return errors.New("FI supporting seed identity or size changed")}
 raw,err:=os.ReadFile(seed.path)
 if err!=nil||!bytes.Equal(raw,seed.raw){return errors.Join(err,errors.New("FI supporting seed readback differs"))}
 _,err=supportingstate.LoadAccounted(seed.path)
 return err
}
