// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.

//go:build windows

package install

import (
 "bytes"
 "errors"
 "fmt"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/windows/certstore"
)

func crlEnrollmentPlanSuffix(report Report,inputs PlanInputs,session *ldapSession)(string,pkiEnrollmentContract,error){
 if !inputs.CRLAPI.AutomaticCertificate()||!strings.EqualFold(strings.TrimSpace(inputs.PKIChoice),"enroll"){return "",pkiEnrollmentContract{},errors.New("automatic CRL identity requires new-install PKI enroll")}
 if report.Config.Presence!=presenceAbsent||report.Trust.Presence!=presenceAbsent{return "",pkiEnrollmentContract{},errors.New("automatic CRL enrollment requires absent local FI configuration and trust")}
 if err:=inputs.CRLAPI.ValidateDeployment();err!=nil{return "",pkiEnrollmentContract{},err}
 dns,err:=approval1PKIExpectedDNS(report);if err!=nil{return "",pkiEnrollmentContract{},err}
 domain,err:=discoverCRLDomainTemplate(report,session);if err!=nil{return "",pkiEnrollmentContract{},err}
 contract:=pkiEnrollmentContract{ExpectedDNS:dns,TemplateName:fiCRLAPIServerTemplateName,TemplateOID:domain.OID}
 if domain.State!="create"{if err:=validatePKIEnrollmentContract(contract);err!=nil{return "",pkiEnrollmentContract{},err}}
 suffix:=crlDomainEnrollmentSuffix(domain,contract,inputs)
 return suffix,contract,nil
}

func planAutomaticCRLEnrollment(plan *InstallPlan,report Report,inputs PlanInputs){
 if !inputs.CRLAPI.AutomaticCertificate(){return}
 block:=func(err error){plan.Actions=append(plan.Actions,PlanAction{Action:planActionBlocked,Authority:"PKI",Target:"FI CRL API enrollment",Detail:err.Error()})}
 if plan.Mode!="NEW INSTALL"||strings.TrimSpace(report.AD.DomainController)==""{block(errors.New("automatic CRL enrollment requires authoritative fresh domain installation"));return}
 session,err:=openLDAPSession(report.AD.DomainController);if err!=nil{block(err);return};defer session.close()
 suffix,_,err:=crlEnrollmentPlanSuffix(report,inputs,session);if err!=nil{block(err);return}
 for i,action:=range plan.Actions{
  if action.Authority=="PKI"&&action.Target=="FI transport PKI"&&action.Action==planActionReconcile{
   plan.Actions[i].Detail+=suffix
   return
  }
 }
 block(errors.New("automatic CRL enrollment has no approved transport PKI mutation boundary"))
}

func enrollApprovedCRLIdentity(before Report,plan InstallPlan,inputs PlanInputs,backend approval1PKIBackend,session *ldapSession,handoff approval1PKIHandoff)(approval1PKIIdentityResult,error){
 domain,err:=discoverCRLDomainTemplate(before,session);if err!=nil{return approval1PKIIdentityResult{},err}
 dns,err:=approval1PKIExpectedDNS(before);if err!=nil{return approval1PKIIdentityResult{},err}
 contract:=pkiEnrollmentContract{ExpectedDNS:dns,TemplateName:fiCRLAPIServerTemplateName,TemplateOID:domain.OID}
 suffix:=crlDomainEnrollmentSuffix(domain,contract,inputs)
 count:=0
 for _,action:=range plan.Actions{
  if action.Authority=="PKI"&&action.Target=="FI transport PKI"&&action.Action==planActionReconcile&&strings.HasSuffix(action.Detail,suffix){count++}
 }
 if count!=1{return approval1PKIIdentityResult{},errors.New("dedicated CRL enrollment contract changed after approval")}
 oid,err:=applyApprovedCRLDomainTemplate(domain);if err!=nil{return approval1PKIIdentityResult{},err}
 observed,ca,err:=verifyCRLTemplatePublication(session,before.AD.ConfigurationNamingContext);if err!=nil{return approval1PKIIdentityResult{},err}
 if observed!=oid||!strings.EqualFold(ca,domain.CA){return approval1PKIIdentityResult{},errors.New("native CRL publication readback differs from approved domain result")}
 contract.TemplateOID=oid
 if err:=validatePKIEnrollmentContract(contract);err!=nil{return approval1PKIIdentityResult{},err}
 result,err:=ensureApproval1PKIIdentity(backend,contract);if err!=nil{return result,err}
 // The tracked enrollment already verifies template, DNS, CNG and trust.
 // Also require the same issuer/root as transport and a distinct SPKI
 // from both evidence roles before authorizing any local mutation.
 chain,err:=deriveApproval1TransportTrustMaterial(result.CertificateSHA256);if err!=nil{return result,err}
 if !strings.EqualFold(chain.IssuerCertificateSHA256,handoff.TransportIssuerSHA256)||!strings.EqualFold(chain.RootCertificateSHA256,handoff.RootCertificateSHA256){return result,errors.New("CRL identity chain differs from approved evidence PKI")}
 leaf,err:=certstore.LoadLocalMachineCertificate(certstore.StoreMy,result.CertificateSHA256);if err!=nil{return result,err}
 for _,pin:=range []string{handoff.TransportCertificateSHA256,handoff.BatchCertificateSHA256}{
  evidence,err:=certstore.LoadLocalMachineCertificate(certstore.StoreMy,pin);if err!=nil{return result,err}
  if bytes.Equal(leaf.RawSubjectPublicKeyInfo,evidence.RawSubjectPublicKeyInfo){return result,errors.New("dedicated CRL identity shares evidence key material")}
 }
 return result,nil
}

func resolveCRLAPIHandoff(inputs PlanInputs,handoff approval1PKIHandoff)(PlanInputs,error){
 if err:=handoff.validate();err!=nil{return PlanInputs{},err}
 if handoff.CRLServerTemplateOID==""||!validSHA256Hex(handoff.CRLServerCertificateSHA256){return PlanInputs{},errors.New("verified dedicated CRL enrollment handoff missing")}
 settings,err:=inputs.CRLAPI.ResolveAutomaticCertificate(handoff.CRLServerCertificateSHA256);if err!=nil{return PlanInputs{},err}
 inputs.CRLAPI=settings
 return inputs,nil
}

func ResolveApprovedCRLAPIInputs(inputs PlanInputs,result Approval1ControllerResult)(PlanInputs,error){
 if !result.PKI.Applied||!result.PKI.Durable||!result.OldPlanInvalidated{return PlanInputs{},errors.New("CRL enrollment has not crossed approved durable PKI boundary")}
 return resolveCRLAPIHandoff(inputs,result.PKI.Handoff)
}

func crlDomainEnrollmentSuffix(domain crlDomainTemplatePlan,contract pkiEnrollmentContract,inputs PlanInputs)string{
 return fmt.Sprintf("; shared CRL template=%s operation=%s oid=%s ca=%s dc=%s domain_plan_sha256=%s; reuse or enroll dedicated machine certificate dns=%s bind=%s backend=%s; derive verified certificate SHA256 before local install",contract.TemplateName,domain.State,domain.OID,domain.CA,domain.DC,domain.Digest,contract.ExpectedDNS,inputs.CRLAPI.Bind,inputs.CRLAPI.BackendAddress)
}
