// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.
package config

import (
 "strings"
 "testing"
)

func TestCRLAPIRequiresExactBackendAddress(t *testing.T) {
 valid:=CRLAPISettings{Bind:"192.0.2.20:8444",BackendAddress:"192.0.2.21",ServerCertificateSHA256:strings.Repeat("a",64)}
 if err:=valid.Validate();err!=nil{t.Fatal(err)}
 for _,address:=range []string{"","0.0.0.0","127.0.0.1","224.0.0.1","192.0.2.0/24","backend.example.org","192.0.2.21:8444","::","2001:db8::1","::ffff:192.0.2.21"}{
  candidate:=valid;candidate.BackendAddress=address
  if err:=candidate.Validate();err==nil{t.Fatalf("invalid backend address admitted: %q",address)}
 }
 if err:=(CRLAPISettings{}).Validate();err!=nil{t.Fatal(err)}
}

func TestCRLAPIRejectsObsoleteClientPin(t *testing.T){
 var s CRLAPISettings
 if handled,err:=assignCRLAPISetting(&s,"crl.api_backend_client_cert_sha256",strings.Repeat("b",64));!handled||err==nil{t.Fatal("obsolete client certificate setting accepted")}
}
