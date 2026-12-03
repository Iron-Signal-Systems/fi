// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.
package config

import (
 "errors"
 "net"
 "strconv"
)

type CRLAPISettings struct {
 Bind string
 ServerCertificateSHA256 string
 BackendClientCertificateSHA256 string
}

func(s CRLAPISettings)Configured()bool{return s.Bind!=""||s.ServerCertificateSHA256!=""||s.BackendClientCertificateSHA256!=""}

func(s CRLAPISettings)Validate()error{
 if !s.Configured(){return nil}
 host,port,err:=net.SplitHostPort(s.Bind)
 if err!=nil{return errors.New("crl.api_bind must be a specific local IP:port")}
 ip:=net.ParseIP(host)
 n,err:=strconv.Atoi(port)
 if ip==nil||ip.IsUnspecified()||ip.IsMulticast()||err!=nil||n<1||n>65535{return errors.New("invalid CRL API bind address")}
 if _,err:=parseSHA256Fingerprint("crl.api_server_cert_sha256",s.ServerCertificateSHA256);err!=nil{return err}
 if _,err:=parseSHA256Fingerprint("crl.api_backend_client_cert_sha256",s.BackendClientCertificateSHA256);err!=nil{return err}
 if s.ServerCertificateSHA256==s.BackendClientCertificateSHA256{return errors.New("CRL API server and backend client certificates must differ")}
 return nil
}

func assignCRLAPISetting(s *CRLAPISettings,key,raw string)(bool,error){
 switch key{
 case "crl.api_bind":s.Bind=raw;return true,nil
 case "crl.api_server_cert_sha256":
  v,err:=parseSHA256Fingerprint(key,raw);s.ServerCertificateSHA256=v;return true,err
 case "crl.api_backend_client_cert_sha256":
  v,err:=parseSHA256Fingerprint(key,raw);s.BackendClientCertificateSHA256=v;return true,err
 default:return false,nil
 }
}
