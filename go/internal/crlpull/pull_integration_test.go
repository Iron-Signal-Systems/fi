// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.
package crlpull

import (
 "context"
 "crypto/ecdsa"
 "crypto/elliptic"
 "crypto/rand"
 "crypto/rsa"
 "crypto/sha256"
 "crypto/tls"
 "crypto/x509"
 "crypto/x509/pkix"
 "errors"
 "fmt"
 "math/big"
 "net"
 "net/http"
 "net/http/httptest"
 "strings"
 "sync/atomic"
 "testing"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/transporttrust"
)

type pollFixture struct {
 root *x509.Certificate
 key *ecdsa.PrivateKey
 now time.Time
}

func newPollFixture(t *testing.T) pollFixture {
 t.Helper()
 now:=time.Now().UTC().Truncate(time.Second)
 key,err:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if err!=nil{t.Fatal(err)}
 ca:=&x509.Certificate{SerialNumber:big.NewInt(1),Subject:pkix.Name{CommonName:"CRL acceptance CA"},NotBefore:now.Add(-time.Hour),NotAfter:now.Add(48*time.Hour),BasicConstraintsValid:true,IsCA:true,KeyUsage:x509.KeyUsageCertSign|x509.KeyUsageCRLSign,SubjectKeyId:[]byte{1,2,3,4}}
 der,err:=x509.CreateCertificate(rand.Reader,ca,ca,&key.PublicKey,key);if err!=nil{t.Fatal(err)}
 root,err:=x509.ParseCertificate(der);if err!=nil{t.Fatal(err)}
 return pollFixture{root,key,now}
}

func(f pollFixture) crl(t *testing.T,n int64,updated,expires time.Duration,revoked ...int64)*x509.RevocationList{
 t.Helper()
 template:=&x509.RevocationList{Number:big.NewInt(n),ThisUpdate:f.now.Add(updated),NextUpdate:f.now.Add(expires)}
 for _,serial:=range revoked{template.RevokedCertificateEntries=append(template.RevokedCertificateEntries,x509.RevocationListEntry{SerialNumber:big.NewInt(serial),RevocationTime:f.now.Add(-time.Minute)})}
 der,err:=x509.CreateRevocationList(rand.Reader,template,f.root,f.key);if err!=nil{t.Fatal(err)}
 crl,err:=x509.ParseRevocationList(der);if err!=nil{t.Fatal(err)}
 return crl
}

func(f pollFixture) leaf(t *testing.T,serial int64,dns string,usage x509.ExtKeyUsage)tls.Certificate{
 t.Helper()
 key,err:=rsa.GenerateKey(rand.Reader,3072);if err!=nil{t.Fatal(err)}
 leaf:=&x509.Certificate{SerialNumber:big.NewInt(serial),Subject:pkix.Name{CommonName:dns},DNSNames:[]string{dns},NotBefore:f.now.Add(-time.Hour),NotAfter:f.now.Add(24*time.Hour),BasicConstraintsValid:false,KeyUsage:x509.KeyUsageDigitalSignature,ExtKeyUsage:[]x509.ExtKeyUsage{usage}}
 der,err:=x509.CreateCertificate(rand.Reader,leaf,f.root,&key.PublicKey,f.key);if err!=nil{t.Fatal(err)}
 parsed,err:=x509.ParseCertificate(der);if err!=nil{t.Fatal(err)}
 return tls.Certificate{Certificate:[][]byte{der},PrivateKey:key,Leaf:parsed}
}

func TestCRLHTTPSRealServerTLSWithoutClientIdentity(t *testing.T){
 f:=newPollFixture(t)
 installed:=f.crl(t,10,-20*time.Minute,2*time.Hour)
 fresh:=f.crl(t,11,-10*time.Minute,3*time.Hour)
 conflict:=f.crl(t,10,-19*time.Minute,2*time.Hour)
 revoked:=f.crl(t,12,-5*time.Minute,4*time.Hour,2)
 server:=f.leaf(t,2,"source.example.org",x509.ExtKeyUsageServerAuth)
 if server.Leaf.BasicConstraintsValid||server.Leaf.IsCA{t.Fatal("fixture must be an AD CS-style non-CA TLS leaf without Basic Constraints")}
 for _,tc:=range []struct{name string;change func(*x509.Certificate)}{
  {"CA",func(c *x509.Certificate){c.IsCA=true}},
  {"certificate signing",func(c *x509.Certificate){c.KeyUsage|=x509.KeyUsageCertSign}},
  {"client EKU",func(c *x509.Certificate){c.ExtKeyUsage=[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}},
 }{t.Run(tc.name,func(t *testing.T){leaf:=*server.Leaf;tc.change(&leaf);if dedicatedTLSRole(&leaf,x509.ExtKeyUsageServerAuth,"source.example.org")==nil{t.Fatal("invalid TLS role accepted")}})}
 var hits atomic.Int64
 var mode atomic.Int32
 endpoint:=httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  hits.Add(1)
  if r.URL.Path!=CurrentPath||r.Method!=http.MethodGet||r.TLS==nil||r.TLS.Version!=tls.VersionTLS13||len(r.TLS.PeerCertificates)!=0{http.Error(w,"bad request",400);return}
  if mode.Load()==1{http.Redirect(w,r,"/other",302);return}
  w.Header().Set("Content-Type","application/pkix-crl")
  raw:=fresh.Raw
  switch mode.Load(){case 2:raw=append(append([]byte(nil),fresh.Raw...),0);case 3:raw=conflict.Raw;case 4:raw=revoked.Raw;case 5:w.Header().Set("Content-Type","text/plain");case 6:raw=make([]byte,MaxDERBytes+1)}
  _,_=w.Write(raw)
 }))
 endpoint.TLS=&tls.Config{MinVersion:tls.VersionTLS13,Certificates:[]tls.Certificate{server},ClientAuth:tls.NoClientCert}
 endpoint.StartTLS();defer endpoint.Close()
 dial:=func(ctx context.Context,network,address string)(net.Conn,error){var d net.Dialer;return d.DialContext(ctx,network,endpoint.Listener.Addr().String())}
 policy:=Policy{Root:f.root,Issuer:f.root,Installed:installed,Port:8444,Workers:2,Timeout:5*time.Second}
 if err:=policy.validate(time.Now());err!=nil{t.Fatal(err)}
 src:=transporttrust.SourceAuthorization{Enabled:true,SourceID:"source.example.org",CRLAPICertificateSHA256:fmt.Sprintf("%x",sha256.Sum256(server.Leaf.Raw)),CRLAPIIssuingCASHA256:fmt.Sprintf("%x",sha256.Sum256(f.root.Raw))}
 got,err:=policy.fetchWithDial(context.Background(),src,dial)
 if err!=nil||got.CRL==nil||got.CRL.Number.Int64()!=11{t.Fatalf("valid server-authenticated HTTPS CRL without a client identity: %v",err)}
 for _,tc:=range []struct{mode int32;name string}{{1,"redirect"},{2,"trailing DER"},{3,"same-number conflict"},{4,"revoked peer"},{5,"wrong content type"},{6,"oversized body"}}{
  t.Run(tc.name,func(t *testing.T){mode.Store(tc.mode);before:=hits.Load();_,err:=policy.fetchWithDial(context.Background(),src,dial);if err==nil{t.Fatal("invalid response accepted")};if tc.mode==3&&!errors.Is(err,errSignedConflict){t.Fatalf("conflict not classified: %v",err)};if hits.Load()!=before+1{t.Fatal("unexpected request count; redirect may have been followed")}})
 }
 mode.Store(0)
 for _,bad:=range []transporttrust.SourceAuthorization{
  {Enabled:false,SourceID:src.SourceID,CRLAPICertificateSHA256:src.CRLAPICertificateSHA256,CRLAPIIssuingCASHA256:src.CRLAPIIssuingCASHA256},
  {Enabled:true,SourceID:"wrong.example.org",CRLAPICertificateSHA256:src.CRLAPICertificateSHA256,CRLAPIIssuingCASHA256:src.CRLAPIIssuingCASHA256},
  {Enabled:true,SourceID:src.SourceID,CRLAPICertificateSHA256:strings.Repeat("0",64),CRLAPIIssuingCASHA256:src.CRLAPIIssuingCASHA256},
  {Enabled:true,SourceID:src.SourceID,CRLAPICertificateSHA256:src.CRLAPICertificateSHA256,CRLAPIIssuingCASHA256:strings.Repeat("0",64)},
 }{before:=hits.Load();if _,err:=policy.fetchWithDial(context.Background(),bad,dial);err==nil{t.Fatal("invalid source accepted")};if hits.Load()!=before{t.Fatal("unauthorized source reached HTTP handler")}}
}

func TestPollSourceFailoverAndSignedConflicts(t *testing.T){
 f:=newPollFixture(t)
 low:=f.crl(t,10,-20*time.Minute,2*time.Hour)
 high:=f.crl(t,11,-10*time.Minute,3*time.Hour)
 conflict:=f.crl(t,11,-9*time.Minute,4*time.Hour)
 badTimeline:=f.crl(t,12,-30*time.Minute,5*time.Hour)
 sources:=[]transporttrust.SourceAuthorization{{SourceID:"a.example.org",Enabled:true},{SourceID:"b.example.org",Enabled:true},{SourceID:"c.example.org",Enabled:true},{SourceID:"disabled.example.org",Enabled:false}}
 p:=Policy{Installed:low,Workers:2}
 run:=func(values map[string]*x509.RevocationList, signedConflict bool)(Result,error){
  return pollSources(context.Background(),p,sources,func(_ context.Context,s transporttrust.SourceAuthorization)(Candidate,error){
   if !s.Enabled{t.Error("disabled source polled")}
   if signedConflict&&s.SourceID=="c.example.org"{return Candidate{},errSignedConflict}
   v:=values[s.SourceID];if v==nil{return Candidate{},errors.New("offline")}
   return Candidate{SourceID:s.SourceID,CRL:v},nil
  })
 }
 got,err:=run(map[string]*x509.RevocationList{"a.example.org":high,"b.example.org":high},false)
 if err!=nil||got.Successful!=2||len(got.Failures)!=1||got.Newest.SourceID!="a.example.org"{t.Fatalf("failover: %+v %v",got,err)}
 for _,tc:=range []struct{values map[string]*x509.RevocationList;conflict bool}{
  {map[string]*x509.RevocationList{"a.example.org":high,"b.example.org":conflict},false},
  {map[string]*x509.RevocationList{"a.example.org":high,"b.example.org":badTimeline},false},
  {map[string]*x509.RevocationList{"a.example.org":high},true},
  {nil,false},
 }{got,err:=run(tc.values,tc.conflict);if err==nil||got.Newest.CRL!=nil{t.Fatalf("ambiguous or unavailable poll yielded candidate: %+v %v",got,err)}}
}
