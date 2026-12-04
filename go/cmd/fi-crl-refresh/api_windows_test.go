// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.
//go:build windows

package main

import (
 "bytes"
 "crypto/tls"
 "crypto/x509"
 "errors"
 "math/big"
 "net/http"
 "net/http/httptest"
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


func TestCRLAPIActualHandlerReturnsExactDERAndRestrictsBackend(t *testing.T){
 crl:=&x509.RevocationList{Raw:[]byte{0x30,0x01,0x00},Number:big.NewInt(99)}
 calls:=0
 handler:=crlAPIHandler("192.0.2.21",func()(*x509.RevocationList,error){calls++;return crl,nil})
 request:=func(method,path,peer string,secure bool)*httptest.ResponseRecorder{
  req:=httptest.NewRequest(method,"https://source.example.org"+path,nil)
  req.RemoteAddr=peer
  if !secure{req.TLS=nil}
  out:=httptest.NewRecorder();handler.ServeHTTP(out,req);return out
 }
 for _,tc:=range []struct{method,peer string;secure bool;status int}{
  {"GET","192.0.2.22:1234",true,http.StatusForbidden},
  {"GET","192.0.2.21:1234",false,http.StatusForbidden},
  {"POST","192.0.2.21:1234",true,http.StatusMethodNotAllowed},
 }{if got:=request(tc.method,"/api/v1/crl/current",tc.peer,tc.secure);got.Code!=tc.status{t.Fatalf("unexpected admission: %d",got.Code)}}
 if calls!=0{t.Fatal("unauthorized request reached CRL reader")}
 got:=request("GET","/api/v1/crl/current","192.0.2.21:1234",true)
 if got.Code!=200||got.Header().Get("Content-Type")!="application/pkix-crl"||!bytes.Equal(got.Body.Bytes(),crl.Raw){t.Fatal("exact DER response failed")}
 if got=request("GET","/api/v1/crl/status","192.0.2.21:1234",true);got.Code!=200||got.Header().Get("Content-Type")!="application/json"{t.Fatal("status endpoint failed")}
 handler=crlAPIHandler("192.0.2.21",func()(*x509.RevocationList,error){return nil,errors.New("expired CRL")})
 if got=request("GET","/api/v1/crl/current","192.0.2.21:1234",true);got.Code!=http.StatusServiceUnavailable{t.Fatal("unavailable CRL was served")}
}
