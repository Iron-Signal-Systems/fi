//go:build windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.
package main

import (
 "context"
 "crypto/sha256"
 "crypto/tls"
 "crypto/x509"
 "encoding/json"
 "errors"
 "fmt"
 "net"
 "net/http"
 "sync"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/crlpublish"
 "github.com/Iron-Signal-Systems/fi/go/internal/receivertrust"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/certstore"
)

// The API controller and LDAP refresh loop share only the atomically
// installed CA-signed CRL file. A listener or LDAP failure cannot serialize
// the other engine. Disabled API is the compatibility state.
func runCombinedCRLRuntime(ctx context.Context,c runtimeConfig,d runtimeDependencies)error{
 own,cancel:=context.WithCancel(ctx);defer cancel()
 // Windows journal handles deny concurrent writers. Serialize just the
 // durable append, never LDAP acquisition or HTTPS request handling.
 appendJournal:=d.appendJournal
 if appendJournal==nil{return errors.New("CRL journal dependency required")}
 var journalMu sync.Mutex
 d.appendJournal=func(path string,record refreshJournalRecord)error{journalMu.Lock();defer journalMu.Unlock();return appendJournal(path,record)}
 done:=make(chan struct{})
 go func(){defer close(done);runAPIController(own,c,d)}()
 err:=runRefreshLoop(own,c,d)
 cancel();<-done
 return err
}

func runAPIController(ctx context.Context,c runtimeConfig,d runtimeDependencies){
 for ctx.Err()==nil{
  operational,_,err:=config.LoadDefault()
  if err==nil&&!operational.CRLAPI.Configured(){err=errors.New("required FI CRL HTTPS configuration missing")}
  if err==nil{err=serveCRLAPI(ctx,c,operational,d)}
  if ctx.Err()!=nil{return}
  if err==nil{err=errors.New("CRL API stopped unexpectedly")}
  at:=time.Now().UTC()
  journalErr:=d.appendJournal(c.JournalPath,refreshJournalRecord{
   RecordKind:"CRLAPIError",Outcome:"Error",Service:windowsCRLRefresherServiceName,
   Timestamp:at.Format(time.RFC3339Nano),TransactionID:refreshTransactionID(at),
   Error:err.Error(),NextAttempt:at.Add(time.Minute).Format(time.RFC3339Nano),
  })
  if journalErr!=nil{return}
  timer:=time.NewTimer(time.Minute)
  select{case <-ctx.Done():timer.Stop();return;case <-timer.C:}
 }
}

func serveCRLAPI(ctx context.Context,c runtimeConfig,operational config.Config,d runtimeDependencies)error{
 settings:=operational.CRLAPI
 if err:=settings.Validate();err!=nil{return err}
 trust,err:=config.LoadTransportTrust(c.TrustConfigPath);if err!=nil{return err}
 if settings.ServerCertificateSHA256==trust.TransportCertificateSHA256||settings.ServerCertificateSHA256==trust.BatchSigningCertificateSHA256{return errors.New("CRL API may not reuse FI evidence certificates")}
 root,err:=certstore.LoadLocalMachineCertificate(certstore.StoreRoot,trust.RootCertificateSHA256);if err!=nil{return err}
 issuer,err:=certstore.LoadLocalMachineCertificate(certstore.StoreCA,trust.TransportIssuerSHA256)
 if err!=nil{issuer,err=certstore.LoadLocalMachineCertificate(certstore.StoreRoot,trust.TransportIssuerSHA256);if err!=nil{return err}}
 identity,err:=certstore.LoadLocalMachineSigningIdentity(settings.ServerCertificateSHA256);if err!=nil{return fmt.Errorf("CRL API CNG server identity: %w",err)}
 defer identity.Close()
 leaf:=identity.Certificate
 if err:=crlpublish.ValidateHTTPSLeaf(leaf,operational.Source.ID);err!=nil{return err}
 if err=leaf.CheckSignatureFrom(issuer);err!=nil{return err}
 roots:=x509.NewCertPool();roots.AddCert(root)
 intermediates:=x509.NewCertPool();intermediates.AddCert(issuer)
 if _,err=leaf.Verify(x509.VerifyOptions{Roots:roots,Intermediates:intermediates,DNSName:operational.Source.ID,KeyUsages:[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}});err!=nil{return err}
 cert,err:=identity.TLSCertificate();if err!=nil{return err}
 if !issuer.Equal(root){cert.Certificate=append(cert.Certificate,issuer.Raw)}
 current:=func()(*x509.RevocationList,error){
  // Configuration changes revoke the active API authorization immediately;
  // a controlled service restart selects a new listener identity.
  nowConfig,_,err:=config.LoadDefault();if err!=nil{return nil,err}
  if nowConfig.CRLAPI!=settings||nowConfig.Receiver!=operational.Receiver||nowConfig.Source!=operational.Source{return nil,errors.New("FI CRL API configuration changed")}
  nowTrust,err:=config.LoadTransportTrust(c.TrustConfigPath);if err!=nil{return nil,err}
  if nowTrust!=trust{return nil,errors.New("FI transport trust configuration changed")}
  crl,err:=receivertrust.LoadCRL(trust.TransportCRLPath);if err!=nil{return nil,err}
  if err=crlpublish.Check(crl,issuer,time.Now(),true);err!=nil{return nil,err}
  if err=receivertrust.ValidateReceiverCertificateNotRevoked(leaf,crl);err!=nil{return nil,err}
  return crl,nil
 }
 tlsConfig:=crlServerTLSConfig(cert)
 handler:=crlAPIHandler(settings.BackendAddress,current)
 server:=&http.Server{TLSConfig:tlsConfig,Handler:handler,ReadHeaderTimeout:5*time.Second,ReadTimeout:10*time.Second,WriteTimeout:10*time.Second,IdleTimeout:5*time.Second,MaxHeaderBytes:8192}
 server.SetKeepAlivesEnabled(false)
 listener,err:=net.Listen("tcp",settings.Bind);if err!=nil{return err};defer listener.Close()
 at:=time.Now().UTC()
 if err=d.appendJournal(c.JournalPath,refreshJournalRecord{RecordKind:"CRLAPIListening",Outcome:"Started",Service:windowsCRLRefresherServiceName,Timestamp:at.Format(time.RFC3339Nano),TransactionID:refreshTransactionID(at),Source:settings.Bind});err!=nil{return err}
 bounded:=&limitedCRLListener{Listener:listener,backend:net.ParseIP(settings.BackendAddress),slots:make(chan struct{},16),closed:make(chan struct{})}
 own,cancel:=context.WithCancel(ctx)
 done:=make(chan struct{})
 go func(){defer close(done);<-own.Done();_ = server.Close()}()
 err=server.ServeTLS(bounded,"","")
 cancel();<-done
 if ctx.Err()!=nil{return nil}
 return err
}

// Limit admitted TLS sockets, including clients that never complete a
// handshake. Closing the server unblocks both Accept and slot admission.
type limitedCRLListener struct{
 net.Listener
 backend net.IP
 slots chan struct{}
 closed chan struct{}
 once sync.Once
}
func(l *limitedCRLListener)Accept()(net.Conn,error){
 for {
  select{case l.slots<-struct{}{}:case <-l.closed:return nil,net.ErrClosed}
  conn,err:=l.Listener.Accept();if err!=nil{<-l.slots;return nil,err}
  peer,ok:=conn.RemoteAddr().(*net.TCPAddr)
  if !ok||l.backend==nil||!l.backend.Equal(peer.IP){_ = conn.Close();<-l.slots;continue}
  return &limitedCRLConn{Conn:conn,release:func(){<-l.slots}},nil
 }
}
func(l *limitedCRLListener)Close()error{
 l.once.Do(func(){close(l.closed)})
 return l.Listener.Close()
}
type limitedCRLConn struct{
 net.Conn
 once sync.Once
 release func()
}
func(c *limitedCRLConn)Close()error{
 err:=c.Conn.Close()
 c.once.Do(c.release)
 return err
}

// Server authentication only. The exact configured backend IP is enforced
// at socket admission and again on the request, never by a forwarded header.
func crlServerTLSConfig(cert tls.Certificate)*tls.Config{
 return &tls.Config{Certificates:[]tls.Certificate{cert},ClientAuth:tls.NoClientCert,MinVersion:tls.VersionTLS13,SessionTicketsDisabled:true}
}
func crlBackendAllowed(remote,backend string)bool{
 host,_,err:=net.SplitHostPort(remote)
 if err!=nil{return false}
 a,b:=net.ParseIP(host),net.ParseIP(backend)
 return a!=nil&&b!=nil&&a.Equal(b)
}

// Serve the already validated CA-signed CRL. The production callback checks
// the current configuration, CRL signature, freshness and revocation.
func crlAPIHandler(backend string,current func()(*x509.RevocationList,error))http.Handler{
 return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.Method!=http.MethodGet{w.Header().Set("Allow","GET");http.Error(w,"method not allowed",http.StatusMethodNotAllowed);return}
  if r.TLS==nil||!crlBackendAllowed(r.RemoteAddr,backend){http.Error(w,"unauthorized",http.StatusForbidden);return}
  crl,err:=current();if err!=nil{http.Error(w,"CRL authorization or freshness unavailable",http.StatusServiceUnavailable);return}
  hash:=fmt.Sprintf("%x",sha256.Sum256(crl.Raw))
  w.Header().Set("Cache-Control","no-store")
  switch r.URL.Path{
  case "/api/v1/crl/current":
   etag:="\""+hash+"\""
   w.Header().Set("ETag",etag)
   if r.Header.Get("If-None-Match")==etag{w.WriteHeader(http.StatusNotModified);return}
   w.Header().Set("Content-Type","application/pkix-crl")
   _,_=w.Write(crl.Raw)
  case "/api/v1/crl/status","/api/v1/health":
   w.Header().Set("Content-Type","application/json")
   _=json.NewEncoder(w).Encode(map[string]any{"status":"valid","issuer":crl.Issuer.String(),"crl_number":crl.Number.String(),"this_update":crl.ThisUpdate.UTC(),"next_update":crl.NextUpdate.UTC(),"sha256":hash})
  default:http.NotFound(w,r)
  }
 })
}
