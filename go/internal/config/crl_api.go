// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.
package config

import (
 "errors"
 "net"
 "strconv"
)

// Deployment-only request, never an installed certificate identity.
const CRLAPIAutomaticCertificate = "auto"

type CRLAPISettings struct {
 Bind string
 BackendAddress string
 ServerCertificateSHA256 string
}

func(s CRLAPISettings)Configured()bool{return s.Bind!=""||s.BackendAddress!=""||s.ServerCertificateSHA256!=""}

func(s CRLAPISettings)AutomaticCertificate()bool{return s.ServerCertificateSHA256==CRLAPIAutomaticCertificate}
func(s CRLAPISettings)Validate()error{return s.validate(false)}
func(s CRLAPISettings)ValidateDeployment()error{return s.validate(true)}
func(s CRLAPISettings)validate(deployment bool)error{
 if !s.Configured(){return nil}
 host,port,err:=net.SplitHostPort(s.Bind)
 if err!=nil{return errors.New("crl.api_bind must be a specific local IP:port")}
 ip:=net.ParseIP(host)
 n,err:=strconv.Atoi(port)
 if ip==nil||ip.IsUnspecified()||ip.IsMulticast()||err!=nil||n<1||n>65535{return errors.New("invalid CRL API bind address")}
 backend:=net.ParseIP(s.BackendAddress)
 if backend==nil||!backend.IsGlobalUnicast()||backend.String()!=s.BackendAddress||ip.IsLoopback()||(ip.To4()==nil)!=(backend.To4()==nil){return errors.New("crl.api_backend_address must be one canonical unicast IP matching listener family")}
 if deployment&&s.AutomaticCertificate(){return nil}
 if _,err:=parseSHA256Fingerprint("crl.api_server_cert_sha256",s.ServerCertificateSHA256);err!=nil{return err}
 return nil
}

func assignCRLAPISetting(s *CRLAPISettings,key,raw string)(bool,error){
 switch key{
 case "crl.api_bind":s.Bind=raw;return true,nil
 case "crl.api_backend_address":s.BackendAddress=raw;return true,nil
 case "crl.api_server_cert_sha256":
  if raw==CRLAPIAutomaticCertificate{s.ServerCertificateSHA256=raw;return true,nil}
  v,err:=parseSHA256Fingerprint(key,raw);s.ServerCertificateSHA256=v;return true,err
 case "crl.api_backend_client_cert_sha256":
  return true,errors.New("obsolete crl.api_backend_client_cert_sha256: remove this setting; HTTPS uses the server identity and exact backend IP")
 default:return false,nil
 }
}

 // Resolve only the certificate identity, preserving both approved endpoints.
 // Native enrollment provenance and trust must be independently verified.
func(s CRLAPISettings)ResolveAutomaticCertificate(pin string)(CRLAPISettings,error){
 if err:=s.ValidateDeployment();err!=nil{return CRLAPISettings{},err}
 if !s.AutomaticCertificate(){return CRLAPISettings{},errors.New("CRL API does not request automatic certificate enrollment")}
 canonical,err:=parseSHA256Fingerprint("crl.api_server_cert_sha256",pin)
 if err!=nil{return CRLAPISettings{},err}
 s.ServerCertificateSHA256=canonical
 if err:=s.Validate();err!=nil{return CRLAPISettings{},err}
 return s,nil
}
