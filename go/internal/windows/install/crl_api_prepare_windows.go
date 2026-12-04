// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.

//go:build windows

package install

import (
 "bytes"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
)

// PrepareCRLDeploymentConfig does not install or retire FI. Existing shared
// AD template definitions, publication and permissions remain untouched.
// Only an explicitly authorized local-machine enrollment may mutate PKI.
func PrepareCRLDeploymentConfig(input,output,bind,backend string,enroll bool,w io.Writer)error{
 if w==nil{return errors.New("CRL preparation output required")}
 in,err:=filepath.Abs(input);if err!=nil{return err}
 out,err:=filepath.Abs(output);if err!=nil{return err}
 if strings.EqualFold(in,out){return errors.New("CRL configuration output must be a new file")}
 if _,err:=os.Lstat(out);!errors.Is(err,os.ErrNotExist){return errors.Join(err,errors.New("CRL configuration output already exists or is inaccessible"))}
 info,err:=os.Lstat(in);if err!=nil{return err}
 if !info.Mode().IsRegular(){return errors.New("deployment input must be a regular file")}
 raw,err:=os.ReadFile(in);if err!=nil{return err}
 c,err:=config.ParseDeploymentProposal(bytes.NewReader(raw));if err!=nil{return err}
 if c.CRLAPI.Configured(){return errors.New("input already contains CRL settings; use the exact prepared configuration or supply an unconfigured proposal")}
 settings:=config.CRLAPISettings{Bind:bind,BackendAddress:backend,ServerCertificateSHA256:strings.Repeat("a",64)}
 if err:=settings.Validate();err!=nil{return err}
 if err:=verifyCRLLocalBind(bind);err!=nil{return err}
 scope,err:=crlAPIFirewallScopeFor(settings);if err!=nil{return err}
 if err:=runCRLAPIFirewall(scope,"preflight","");err!=nil{return err}
 var report Report
 discoverHost(&report)
 discoverDomainJoin(&report)
 if report.Join.Status!="domain"{return errors.New("CRL server enrollment requires an AD-joined source")}
 dns,err:=approval1PKIExpectedDNS(report);if err!=nil{return err}
 if !strings.EqualFold(dns,c.Source.ID){return errors.New("deployment source DNS does not match this Windows computer")}
 discoverActiveDirectory(&report)
 if strings.TrimSpace(report.AD.DomainController)==""||strings.TrimSpace(report.AD.ConfigurationNamingContext)==""{return errors.New("AD certificate template authority unavailable")}
 session,err:=openLDAPSession(report.AD.DomainController);if err!=nil{return err}
 defer session.close()
 b:=&nativeApproval1PKIBackend{session:session}
 oid,err:=resolveCertificateTemplateOID(session,report.AD.ConfigurationNamingContext,fiCRLAPIServerTemplateName)
 if err!=nil{return fmt.Errorf("dedicated AD CS template %s unavailable; no shared PKI mutation performed: %w",fiCRLAPIServerTemplateName,err)}
 cas,err:=discoverEnterpriseCertificateAuthorities(session,report.AD.ConfigurationNamingContext)
 if err!=nil{return err}
 common:=enterpriseCAsPublishingAll(cas,[]string{fiTransportClientTemplateName,fiBatchSigningTemplateName,fiReceiverTLSTemplateName,fiCRLAPIServerTemplateName})
 if len(common)!=1{return fmt.Errorf("CRL HTTPS requires one unambiguous common FI issuing CA publishing all four templates; observed=%v; no shared PKI mutation performed",enterpriseCAConfigurations(common))}
 // Enrollment may use any CA offering this template. Refuse ambiguous
 // publication rather than accepting an identity from a different issuer.
 for _,ca:=range cas{
  if enterpriseCAPublishesTemplate(ca,fiCRLAPIServerTemplateName)&&!strings.EqualFold(ca.Configuration,common[0].Configuration){
   return fmt.Errorf("CRL HTTPS template is also published by a different CA %s",ca.Configuration)
  }
 }
 fmt.Fprintf(w,"CRL dedicated issuing CA: %s\n",common[0].Configuration)
 contract:=pkiEnrollmentContract{ExpectedDNS:dns,TemplateName:fiCRLAPIServerTemplateName,TemplateOID:oid}
 existing,found,err:=b.FindReusable(contract);if err!=nil{return err}
 disposition:="reused"
 pin:=existing.CertificateSHA256
 if !found{
  if !enroll{return errors.New("no unique valid dedicated CRL HTTPS machine certificate; use explicit -crl-enroll after the dedicated template is provisioned")}
  // Existing machine certificate enrollment authorization is not broadened.
  // AD CS decides whether this computer is allowed to enroll.
  fmt.Fprintf(w,"CRL dedicated machine enrollment: template=%s OID=%s DNS=%s\n",contract.TemplateName,oid,dns)
  result,err:=ensureApproval1PKIIdentity(b,contract);if err!=nil{return err}
  pin=result.CertificateSHA256
  disposition=result.Disposition
 }
 settings.ServerCertificateSHA256=pin
 if err:=settings.Validate();err!=nil{return err}
 encoded,err:=appendCRLDeploymentSettings(raw,settings);if err!=nil{return err}
 file,err:=os.OpenFile(out,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600);if err!=nil{return err}
 if _,err=file.Write(encoded);err!=nil{_ = file.Close();return errors.Join(err,os.Remove(out))}
 if err=errors.Join(file.Sync(),file.Close());err!=nil{return errors.Join(err,os.Remove(out))}
 if err:=PreflightFreshCRLAPI(out);err!=nil{return errors.Join(err,os.Remove(out))}
 fmt.Fprintf(w,"FI CRL CONFIG PREPARATION PASS: %s certificate=%s bind=%s backend=%s output=%s\n",disposition,pin,bind,backend,out)
 return nil
}
func appendCRLDeploymentSettings(raw []byte,s config.CRLAPISettings)([]byte,error){
 if !s.Configured(){return nil,errors.New("CRL HTTPS settings required")}
 if err:=s.Validate();err!=nil{return nil,err}
 original,err:=config.ParseDeploymentProposal(bytes.NewReader(raw));if err!=nil{return nil,err}
 if original.CRLAPI.Configured(){return nil,errors.New("CRL HTTPS settings already present")}
 var out bytes.Buffer
 out.Write(raw)
 fmt.Fprintf(&out,"\ncrl.api_bind = %s\ncrl.api_backend_address = %s\ncrl.api_server_cert_sha256 = %s\n",s.Bind,s.BackendAddress,s.ServerCertificateSHA256)
 parsed,err:=config.ParseDeploymentProposal(bytes.NewReader(out.Bytes()));if err!=nil{return nil,err}
 if parsed.CRLAPI!=s{return nil,errors.New("CRL configuration roundtrip mismatch")}
 return out.Bytes(),nil
}
