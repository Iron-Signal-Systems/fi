// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.
//go:build windows

package main

import (
 "crypto/tls"
 "testing"
)
func TestCRLHTTPSUsesServerAuthenticationAndExactBackendIP(t *testing.T){
 c:=crlServerTLSConfig(tls.Certificate{})
 if c.ClientAuth!=tls.NoClientCert||c.MinVersion!=tls.VersionTLS13{t.Fatal("unexpected CRL TLS authentication policy")}
 for _,sample:=range []struct{remote string;allowed bool}{
  {"192.168.20.218:45000",true},
  {"192.168.20.217:45000",false},
  {"127.0.0.1:45000",false},
  {"[::ffff:192.168.20.218]:45000",true},
  {"192.168.20.218",false},
 }{if crlBackendAllowed(sample.remote,"192.168.20.218")!=sample.allowed{t.Errorf("incorrect admission: %s",sample.remote)}}
}
