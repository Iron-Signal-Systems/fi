// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.
//go:build windows

package install

import (
 "bytes"
 "errors"
 "fmt"
 "os"
 "net"
 "strings"
 "time"
 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/certstore"
)

// PreflightFreshCRLAPI is read-only and runs before REPLACE. The new
// dedicated machine identity is explicitly selected, never an evidence key.
func PreflightFreshCRLAPI(path string)error{
 if path==""{return errors.New("fresh installation requires -config with CRL HTTPS bind, backend address and dedicated server certificate SHA256")}
 raw,err:=os.ReadFile(path);if err!=nil{return err}
 c,err:=config.ParseDeploymentProposal(bytes.NewReader(raw));if err!=nil{return err}
 if !c.CRLAPI.Configured(){return errors.New("required CRL HTTPS settings missing: crl.api_bind, crl.api_backend_address, crl.api_server_cert_sha256")}
 if err:=c.CRLAPI.ValidateDeployment();err!=nil{return err}
 if err:=verifyCRLLocalBind(c.CRLAPI.Bind);err!=nil{return err}
 scope,err:=crlAPIFirewallScopeForDeployment(c.CRLAPI);if err!=nil{return err}
 if err:=runCRLAPIFirewall(scope,"preflight","");err!=nil{return err}
 // Validate the actual published template OID, not just the leaf EKU.
 var report Report
 discoverHost(&report)
 discoverDomainJoin(&report)
 if report.Join.Status!="domain"{return errors.New("CRL server identity requires an AD-joined source")}
 dns,err:=approval1PKIExpectedDNS(report);if err!=nil{return err}
 if !strings.EqualFold(dns,c.Source.ID){return errors.New("CRL source DNS does not match local machine")}
 discoverActiveDirectory(&report)
 if strings.TrimSpace(report.AD.DomainController)==""||strings.TrimSpace(report.AD.ConfigurationNamingContext)==""{return errors.New("AD certificate template authority unavailable")}
 session,err:=openLDAPSession(report.AD.DomainController);if err!=nil{return err}
 defer session.close()
 // Automatic enrollment may plan creation or publication, never mutate.
 if c.CRLAPI.AutomaticCertificate(){
  _,err:=discoverCRLDomainTemplate(report,session)
  return err
 }
 domain,err:=discoverCRLDomainTemplate(report,session)
 if err!=nil{return err}
 if domain.State!="ready"{return errors.New("explicit CRL certificate pin requires verified published template; use automatic enrollment for provisioning")}
 oid,_,err:=verifyCRLTemplatePublication(session,report.AD.ConfigurationNamingContext)
 if err!=nil{return err}
 if oid!=domain.OID{return errors.New("dedicated CRL template OID changed during preflight")}
 pin:=c.CRLAPI.ServerCertificateSHA256
 leaf,err:=certstore.LoadLocalMachineCertificate(certstore.StoreMy,pin)
 if err!=nil{return fmt.Errorf("dedicated CRL HTTPS server certificate not installed: %w",err)}
 if err:=validateCRLAPIServerRole(leaf,c.Source.ID);err!=nil{return err}
 now:=time.Now()
 if now.Before(leaf.NotBefore)||now.After(leaf.NotAfter){return errors.New("CRL HTTPS certificate outside validity period")}
 if err:=verifyLocalMachineCNGPrivateKeyContract(pin);err!=nil{return err}
 if err:=verifyLocalMachineCertificateTrust(pin);err!=nil{return fmt.Errorf("CRL HTTPS server chain: %w",err)}
 certificates,err:=snapshotLocalMachinePKICertificates(oid)
 if err!=nil{return err}
 for _,certificate:=range certificates{
  if strings.EqualFold(certificate.CertificateSHA256,pin){
   return verifyTrackedPKICertificateContract(certificate,pkiEnrollmentContract{ExpectedDNS:dns,TemplateName:fiCRLAPIServerTemplateName,TemplateOID:oid})
  }
 }
 return errors.New("CRL HTTPS certificate does not originate from the dedicated published AD template")
}

func verifyCRLLocalBind(bind string)error{
 host,_,err:=net.SplitHostPort(bind);if err!=nil{return err}
 ips,err:=net.InterfaceAddrs();if err!=nil{return err}
 for _,addr:=range ips{ip,_,err:=net.ParseCIDR(addr.String());if err==nil&&ip.Equal(net.ParseIP(host)){return nil}}
 return errors.New("CRL bind IP is not assigned to this Windows host")
}

// Read-only native LDAP prerequisite; no RSAT dependency on a file server.
func verifyCRLTemplatePublication(session *ldapSession,nc string)(string,string,error){
 oid,err:=resolveCertificateTemplateOID(session,nc,fiCRLAPIServerTemplateName)
 if err!=nil{return "","",fmt.Errorf("dedicated AD CS template %s unavailable: %w",fiCRLAPIServerTemplateName,err)}
 cas,err:=discoverEnterpriseCertificateAuthorities(session,nc);if err!=nil{return "","",err}
 common:=enterpriseCAsPublishingAll(cas,[]string{fiTransportClientTemplateName,fiBatchSigningTemplateName,fiReceiverTLSTemplateName,fiCRLAPIServerTemplateName})
 if len(common)!=1{return "","",fmt.Errorf("CRL HTTPS requires one common issuing CA publishing all FI templates; observed=%v",enterpriseCAConfigurations(common))}
 for _,ca:=range cas{
  if enterpriseCAPublishesTemplate(ca,fiCRLAPIServerTemplateName)&&!strings.EqualFold(ca.Configuration,common[0].Configuration){return "","",fmt.Errorf("CRL template also published by different CA %s",ca.Configuration)}
 }
 return oid,common[0].Configuration,nil
}
