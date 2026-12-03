// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.
package crlpull

import (
 "bytes"
 "context"
 "crypto/tls"
 "crypto/rsa"
 "crypto/sha256"
 "crypto/x509"
 "errors"
 "fmt"
 "io"
 "net"
 "net/http"
 "net/url"
 "strconv"
 "sort"
 "strings"
 "sync"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/crlpublish"
 "github.com/Iron-Signal-Systems/fi/go/internal/receivertrust"
 "github.com/Iron-Signal-Systems/fi/go/internal/transporttrust"
)

const CurrentPath = "/api/v1/crl/current"
const MaxDERBytes = 4 << 20

// Policy is a single issuing-CA polling boundary. No evidence or database access.
type Policy struct {
 Root, Issuer *x509.Certificate
 Installed *x509.RevocationList
 ClientCertificate tls.Certificate
 Port, Workers int
 Timeout time.Duration
}

type Candidate struct {
 SourceID string
 CRL *x509.RevocationList
}

type Result struct {
 Newest Candidate
 Failures map[string]error
 Successful int
}

// A dedicated TLS identity may not carry evidence or opposite TLS roles.
func dedicatedTLSRole(cert *x509.Certificate, usage x509.ExtKeyUsage, dns string) error {
 if cert==nil || cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage!=x509.KeyUsageDigitalSignature ||
  len(cert.ExtKeyUsage)!=1 || cert.ExtKeyUsage[0]!=usage || len(cert.UnknownExtKeyUsage)!=0 {
  return errors.New("dedicated CRL TLS role required")
 }
 key,ok:=cert.PublicKey.(*rsa.PublicKey)
 if !ok||key.N==nil||key.N.BitLen()<3072{return errors.New("CRL TLS RSA key must be at least 3072 bits")}
 if len(cert.DNSNames)!=1||!validDNS(cert.DNSNames[0])||len(cert.IPAddresses)!=0||len(cert.EmailAddresses)!=0||len(cert.URIs)!=0{
  return errors.New("CRL TLS identity requires one exact DNS SAN")
 }
 if dns!=""&&!strings.EqualFold(dns,cert.DNSNames[0]){return errors.New("CRL TLS source DNS SAN mismatch")}
 return nil
}

var errSignedConflict = errors.New("conflicting CA-signed CRLs with the same number")


func (p Policy) validate(now time.Time) error {
 if p.Root == nil || p.Issuer == nil || p.Installed == nil { return errors.New("pinned root, issuer and installed CRL required") }
 if p.Port < 1 || p.Port > 65535 || p.Workers < 1 || p.Workers > 32 || p.Timeout <= 0 || p.Timeout > time.Minute {
  return errors.New("invalid CRL polling bounds")
 }
 if err := crlpublish.Check(p.Installed,p.Issuer,now,true); err != nil { return fmt.Errorf("installed CRL: %w",err) }
 if len(p.ClientCertificate.Certificate)==0 || p.ClientCertificate.PrivateKey==nil { return errors.New("backend mTLS identity required") }
 leaf,err:=x509.ParseCertificate(p.ClientCertificate.Certificate[0]);if err!=nil{return err}
 if err:=dedicatedTLSRole(leaf,x509.ExtKeyUsageClientAuth,"");err!=nil{return fmt.Errorf("backend client: %w",err)}
 roots:=x509.NewCertPool();roots.AddCert(p.Root)
 intermediates:=x509.NewCertPool();intermediates.AddCert(p.Issuer)
 if err:=leaf.CheckSignatureFrom(p.Issuer);err!=nil{return fmt.Errorf("backend client issuer: %w",err)}
 if _,err=leaf.Verify(x509.VerifyOptions{Roots:roots,Intermediates:intermediates,CurrentTime:now,KeyUsages:[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}});err!=nil{return err}
 return receivertrust.ValidateReceiverCertificateNotRevoked(leaf,p.Installed)
}

// Source IDs must be DNS names, not URLs, arbitrary hosts or IP literals.
func validDNS(name string) bool {
 if len(name)>253 || net.ParseIP(name)!=nil || !strings.Contains(name,".") { return false }
 for _, label := range strings.Split(name,".") {
  if len(label)==0 || len(label)>63 || label[0]=='-' || label[len(label)-1]=='-' { return false }
  for _,r:=range label { if !(r>='a'&&r<='z'||r>='A'&&r<='Z'||r>='0'&&r<='9'||r=='-') {return false} }
 }
 return true
}

func (p Policy) fetch(ctx context.Context, source transporttrust.SourceAuthorization) (Candidate,error) {
 return p.fetchWithDial(ctx,source,nil)
}

// Only package tests supply a dial function; production uses the system resolver.
func (p Policy) fetchWithDial(ctx context.Context, source transporttrust.SourceAuthorization, dial func(context.Context,string,string)(net.Conn,error)) (Candidate,error) {
 if !source.Enabled || !validDNS(source.SourceID) { return Candidate{},errors.New("source is disabled or not a DNS identity") }
 roots:=x509.NewCertPool();roots.AddCert(p.Root)
 if source.CRLAPICertificateSHA256=="" || source.CRLAPIIssuingCASHA256=="" { return Candidate{},errors.New("registered source has no separate CRL API TLS pins") }
 transport:=&http.Transport{
  DialContext:dial, DisableKeepAlives:true, DisableCompression:true,
  TLSHandshakeTimeout:p.Timeout,
  MaxResponseHeaderBytes:16384,
  TLSClientConfig:&tls.Config{
   MinVersion:tls.VersionTLS13,RootCAs:roots,ServerName:source.SourceID,
   Certificates:[]tls.Certificate{p.ClientCertificate},
   VerifyConnection:func(state tls.ConnectionState)error{
    if len(state.VerifiedChains)==0 || len(state.PeerCertificates)==0 { return errors.New("verified HTTPS identity required") }
    leaf:=state.PeerCertificates[0]
    if err:=dedicatedTLSRole(leaf,x509.ExtKeyUsageServerAuth,source.SourceID);err!=nil{return err}
    if err:=leaf.CheckSignatureFrom(p.Issuer);err!=nil{return err}
    if err:=crlpublish.Check(p.Installed,p.Issuer,time.Now(),true);err!=nil{return err}
    if err:=receivertrust.ValidateReceiverCertificateNotRevoked(leaf,p.Installed);err!=nil{return err}
    if fmt.Sprintf("%x",sha256.Sum256(leaf.Raw))!=source.CRLAPICertificateSHA256 || fmt.Sprintf("%x",sha256.Sum256(p.Issuer.Raw))!=source.CRLAPIIssuingCASHA256{return errors.New("CRL API certificate or issuer pin mismatch")}
    return nil
   },
  },
 }
 defer transport.CloseIdleConnections()
 client:=&http.Client{Transport:transport,Timeout:p.Timeout,CheckRedirect:func(*http.Request,[]*http.Request)error{return errors.New("CRL endpoint redirects prohibited")}}
 endpoint:=url.URL{Scheme:"https",Host:net.JoinHostPort(source.SourceID,strconv.Itoa(p.Port)),Path:CurrentPath}
 req,err:=http.NewRequestWithContext(ctx,http.MethodGet,endpoint.String(),nil);if err!=nil{return Candidate{},err}
 req.Header.Set("Accept","application/pkix-crl")
 resp,err:=client.Do(req);if err!=nil{return Candidate{},err};defer resp.Body.Close()
 if resp.StatusCode!=http.StatusOK || resp.Header.Get("Content-Type")!="application/pkix-crl" || resp.Header.Get("Content-Encoding")!="" {return Candidate{},fmt.Errorf("unexpected CRL response: %d",resp.StatusCode)}
 raw,err:=io.ReadAll(io.LimitReader(resp.Body,MaxDERBytes+1));if err!=nil{return Candidate{},err}
 if len(raw)==0 || len(raw)>MaxDERBytes {return Candidate{},errors.New("invalid CRL response length")}
 crl,err:=x509.ParseRevocationList(raw);if err!=nil{return Candidate{},err}
 if !bytes.Equal(raw,crl.Raw){return Candidate{},errors.New("trailing CRL data")}
 now:=time.Now()
 if err=crlpublish.Check(crl,p.Issuer,now,true);err!=nil{return Candidate{},err}
 if crl.Number.Cmp(p.Installed.Number)==0&&!bytes.Equal(crl.Raw,p.Installed.Raw){return Candidate{},errSignedConflict}
 if err=crlpublish.RejectRollback(crl,p.Installed,now);err!=nil{return Candidate{},err}
 // The peer must still be authorized by the CRL it offers. Never adopt data
 // from an endpoint revoked by that same candidate.
 if resp.TLS==nil || len(resp.TLS.PeerCertificates)==0{return Candidate{},errors.New("missing HTTPS peer")}
 if err=receivertrust.ValidateReceiverCertificateNotRevoked(resp.TLS.PeerCertificates[0],crl);err!=nil{return Candidate{},err}
 return Candidate{SourceID:source.SourceID,CRL:crl},nil
}

// Poll queries every enabled registered source with bounded parallelism.
// Metadata is never trusted for selection: only independently verified DER.
// No disk mutation occurs here; a failed or equivocal poll cannot activate trust.
func Poll(ctx context.Context,p Policy,registry receivertrust.SourceRegistry)(Result,error){
 if ctx==nil{return Result{},errors.New("context required")}
 if err:=p.validate(time.Now());err!=nil{return Result{},err}
 return pollSources(ctx,p,registry.Authorizations(),p.fetch)
}

func pollSources(ctx context.Context,p Policy,sources []transporttrust.SourceAuthorization,fetch func(context.Context,transporttrust.SourceAuthorization)(Candidate,error))(Result,error){
 jobs:=make(chan transporttrust.SourceAuthorization)
 type reply struct{source string; candidate Candidate; err error}
 replies:=make(chan reply)
 var wg sync.WaitGroup
 for i:=0;i<p.Workers;i++{wg.Add(1);go func(){defer wg.Done();for s:=range jobs{c,err:=fetch(ctx,s);replies<-reply{s.SourceID,c,err}}}()}
 go func(){defer close(jobs);for _,s:=range sources{if !s.Enabled{continue};select{case jobs<-s:case <-ctx.Done():return}}}()
 go func(){wg.Wait();close(replies)}()
 result:=Result{Failures:make(map[string]error)}
 var candidates []Candidate
 conflict:=false
 for r:=range replies{
  if r.err!=nil{
   result.Failures[r.source]=r.err
   if errors.Is(r.err,errSignedConflict){conflict=true}
   continue
  }
  result.Successful++
  candidates=append(candidates,r.candidate)
 }
 if err:=ctx.Err();err!=nil{return result,err}
 if conflict{return result,errSignedConflict}
 if len(candidates)==0{return result,errors.New("no valid CRL returned by enabled registered sources")}
 // Compare all authenticated candidates, not just each to the installed
 // floor. Reject incompatible CA-signed timelines regardless of response order.
 sort.Slice(candidates,func(i,j int)bool{
  cmp:=candidates[i].CRL.Number.Cmp(candidates[j].CRL.Number)
  if cmp==0{return candidates[i].SourceID<candidates[j].SourceID}
  return cmp<0
 })
 for i:=1;i<len(candidates);i++{
  prev,next:=candidates[i-1].CRL,candidates[i].CRL
  if next.Number.Cmp(prev.Number)==0&&!bytes.Equal(next.Raw,prev.Raw){return result,errSignedConflict}
  if err:=crlpublish.RejectRollback(next,prev,time.Now());err!=nil{return result,fmt.Errorf("inconsistent signed CRL timeline: %w",err)}
 }
 // Stable source choice among identical latest CRLs.
 newest:=candidates[len(candidates)-1]
 for i:=len(candidates)-2;i>=0&&candidates[i].CRL.Number.Cmp(newest.CRL.Number)==0;i--{newest=candidates[i]}
 result.Newest=newest
 return result,nil
}
