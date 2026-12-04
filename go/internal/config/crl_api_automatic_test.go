// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.
package config
import ("strings";"testing")
func TestCRLAutomaticCertificateIsDeploymentOnly(t *testing.T){
 s:=CRLAPISettings{Bind:"192.0.2.20:8444",BackendAddress:"192.0.2.21"}
 handled,err:=assignCRLAPISetting(&s,"crl.api_server_cert_sha256","auto")
 if err!=nil||!handled||!s.AutomaticCertificate(){t.Fatalf("automatic selection: %v %v %+v",handled,err,s)}
 if err:=s.ValidateDeployment();err!=nil{t.Fatal(err)}
 if err:=s.Validate();err==nil{t.Fatal("runtime admitted automatic certificate request")}
 for _,pin:=range []string{"","auto","invalid"}{
  if _,err:=s.ResolveAutomaticCertificate(pin);err==nil{t.Fatalf("invalid enrollment result accepted: %q",pin)}
 }
 resolved,err:=s.ResolveAutomaticCertificate(strings.Repeat("a",64))
 if err!=nil{t.Fatal(err)}
 if resolved.Bind!=s.Bind||resolved.BackendAddress!=s.BackendAddress||resolved.AutomaticCertificate(){t.Fatal("resolution changed approved listener scope")}
 if err:=resolved.Validate();err!=nil{t.Fatal(err)}
 if _,err:=resolved.ResolveAutomaticCertificate(strings.Repeat("b",64));err==nil{t.Fatal("replaced explicit certificate pin")}
 s.BackendAddress="0.0.0.0"
 if err:=s.ValidateDeployment();err==nil{t.Fatal("automatic mode bypassed address policy")}
}
