// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import (
 "errors"
 "fmt"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

// IndependentFIIdentities is the fresh-install role contract. The existing
// shared CollectorSender identity is retained only as the server collector
// account; it never authorizes a second runtime in the new plan.
type IndependentFIIdentities struct {
 Server, Governed, Source, Sender, Security DesiredFIIdentity
 GovernedObservation DesiredFIIdentity
 USNReader, ObjReader, CRLRefresher DesiredFIIdentity
}

func DeriveIndependentFIIdentities(computer,domain string,four ...bool)(IndependentFIIdentities,error){
 if len(four)>1{return IndependentFIIdentities{},errors.New("ambiguous FI independent role inventory")}
 old,err:=DeriveDesiredFIIdentities(computer,domain)
 if err!=nil{return IndependentFIIdentities{},err}
 token:=desiredFIHostToken(computer,domain)
 domain=strings.TrimSpace(domain)
 makeRole:=func(role,prefix string)(DesiredFIIdentity,error){
  return desiredFIIdentity(domain,role,prefix+token+"$")
 }
 governed,err:=makeRole("FIGovernedRootCollector","gFI-GOV-")
 if err!=nil{return IndependentFIIdentities{},err}
 source,err:=makeRole("FIUSNEngine","gFI-SRC-")
 if err!=nil{return IndependentFIIdentities{},err}
 sender,err:=makeRole("FISender","gFI-SND-")
 if err!=nil{return IndependentFIIdentities{},err}
 server:=old.CollectorSender
 server.Role="FICollector"
 result:=IndependentFIIdentities{
  Server:server,Governed:governed,Source:source,Sender:sender,
  USNReader:old.USNReader,ObjReader:old.ObjReader,CRLRefresher:old.CRLRefresher,
 }
 if len(four)==1&&four[0]{
  result.Security,err=makeRole("FISecurityEngine","gFI-SEC-")
  if err!=nil{return IndependentFIIdentities{},err}
 }
 seen:=map[string]bool{}
 for _,id:=range result.List(){
  key:=strings.ToUpper(id.Account)
  if key==""||seen[key]{return IndependentFIIdentities{},errors.New("FI independent account collision")}
  seen[key]=true
 }
 return result,nil
}

// DeriveFiveProducerFIIdentities uses the same canonical host-token
// naming and length bounds as every other installed FI account.
func DeriveFiveProducerFIIdentities(computer,domain string)(IndependentFIIdentities,error){
 i,err:=DeriveIndependentFIIdentities(computer,domain,true)
 if err!=nil{return IndependentFIIdentities{},err}
 i.GovernedObservation,err=desiredFIIdentity(strings.TrimSpace(domain),"FIGovernedObservationEngine","gFI-OBS-"+desiredFIHostToken(computer,domain)+"$")
 if err!=nil{return IndependentFIIdentities{},err}
 seen:=map[string]bool{}
 for _,id:=range i.List(){
  key:=strings.ToUpper(id.Account)
  if key==""||seen[key]{return IndependentFIIdentities{},errors.New("FI independent account collision")}
  seen[key]=true
 }
 return i,nil
}

func (i IndependentFIIdentities) List()[]DesiredFIIdentity{
 result:=[]DesiredFIIdentity{i.Server,i.Governed,i.Source,i.Sender,i.USNReader,i.ObjReader,i.CRLRefresher}
 if i.Security.Account!=""{result=append(result,i.Security)}
 if i.GovernedObservation.Account!=""{result=append(result,i.GovernedObservation)}
 return result
}

// BindIndependentFIIdentitySIDs binds the AD-proven identity of every role.
// The installer caller must obtain and independently revalidate those SIDs
// through existing authoritativeDesiredFIIdentitySID before local mutation.
func BindIndependentFIIdentitySIDs(i IndependentFIIdentities, resolve func(DesiredFIIdentity)(string,error))(IndependentFIIdentities,error){
 if resolve==nil{return IndependentFIIdentities{},errors.New("missing authoritative FI identity resolver")}
 seen:=map[string]bool{}
 pointers:=[]*DesiredFIIdentity{&i.Server,&i.Governed,&i.Source,&i.Sender,&i.USNReader,&i.ObjReader,&i.CRLRefresher}
 if i.Security.Account!=""{pointers=append(pointers,&i.Security)}else if i.Security!=(DesiredFIIdentity{}){return IndependentFIIdentities{},errors.New("incomplete FI Security identity")}
 if i.GovernedObservation.Account!=""{
  if i.Security.Account==""||i.GovernedObservation.Role!="FIGovernedObservationEngine"{return IndependentFIIdentities{},errors.New("invalid FI governed observation role inventory")}
  pointers=append(pointers,&i.GovernedObservation)
 }else if i.GovernedObservation!=(DesiredFIIdentity{}){return IndependentFIIdentities{},errors.New("incomplete FI observation identity")}
 for _,p:=range pointers{
  if p.Account==""||p.SAMAccountName==""{return IndependentFIIdentities{},errors.New("missing FI role account")}
  sid,err:=resolve(*p)
  if err!=nil{return IndependentFIIdentities{},fmt.Errorf("bind %s: %w",p.Role,err)}
  parsed,err:=sealedDesiredFIIdentitySID(DesiredFIIdentity{Account:p.Account,SID:sid})
  if err!=nil||parsed==nil||parsed.String()!=sid||!strings.HasPrefix(sid,"S-1-5-21-")||seen[sid]{
   return IndependentFIIdentities{},fmt.Errorf("noncanonical, duplicate or untrusted SID for %s",p.Role)
  }
  seen[sid]=true;p.SID=sid
 }
 return i,nil
}

func (i IndependentFIIdentities) Writers()ficustody.IndependentWriterSIDs{
 return ficustody.IndependentWriterSIDs{Server:i.Server.SID,Governed:i.Governed.SID,USN:i.Source.SID,Sender:i.Sender.SID,Security:i.Security.SID,GovernedObservation:i.GovernedObservation.SID}
}

// Installed writer SIDs must remain identical to the authoritative AD
// identities. A matching directory DACL alone does not authorize a replaced
// or reassigned managed service account.
func verifyInstalledIndependentWriterBinding(c ConfigState,ids DesiredFIIdentities)error{
 if !ids.Independent||c.StorageLayout!="independent-v1"{return errors.New("FI independent installed identity contract missing")}
 w:=c.IndependentWriters
 five:=c.ProducerResources.FiveProducerConfigured()
 if five!=(ids.GovernedObservation.Account!=""){return errors.New("FI installed observation identity inventory differs")}
 if five{if err:=w.ValidateFiveProducers();err!=nil{return err}}else if err:=w.ValidateForProducers(c.ProducerResources.Configured());err!=nil{return err}
 if c.ProducerResources.Configured()!=(ids.Security.Account!=""){return errors.New("FI installed Security identity inventory differs")}
 pairs:=[]struct{expected string;role DesiredFIIdentity}{
  {w.Server,ids.CollectorSender},{w.Governed,ids.Governed},{w.USN,ids.Source},{w.Sender,ids.Sender},
 }
 if ids.Security.Account!=""{pairs=append(pairs,struct{expected string;role DesiredFIIdentity}{w.Security,ids.Security})}
 if five{pairs=append(pairs,struct{expected string;role DesiredFIIdentity}{w.GovernedObservation,ids.GovernedObservation})}
 for _,x:=range pairs{
  if x.role.SID==""||x.expected!=x.role.SID{return fmt.Errorf("FI installed writer SID differs from authoritative AD identity for %s",x.role.Role)}
 }
 return nil
}
