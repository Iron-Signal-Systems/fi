// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.
package receivertrust

import (
 "bytes"
 "crypto/x509"
 "errors"
 "fmt"
 "sync"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/crlpublish"
)

// NewCRLSnapshotLoader pins the startup issuers and remembers the most recent
// validated CRL pair. Calls are serialized only for the small trust snapshot;
// evidence processing and TLS handshakes run outside this lock. A malformed,
// expired, conflicting or rolled-back replacement is never used.
func NewCRLSnapshotLoader(transportIssuer,batchIssuer *x509.Certificate,transport,batch *x509.RevocationList) func()(*x509.RevocationList,*x509.RevocationList,error){
 var mu sync.Mutex
 return func()(*x509.RevocationList,*x509.RevocationList,error){
  mu.Lock();defer mu.Unlock()
  t,err:=LoadCRL(TransportCRLPath);if err!=nil{return nil,nil,err}
  b,err:=LoadCRL(BatchCRLPath);if err!=nil{return nil,nil,err}
  now:=time.Now()
  for _,pair:=range []struct{label string; next,old *x509.RevocationList; issuer *x509.Certificate}{
   {"transport",t,transport,transportIssuer},{"batch",b,batch,batchIssuer},
  }{
   if err:=crlpublish.Check(pair.next,pair.issuer,now,true);err!=nil{return nil,nil,fmt.Errorf("%s CRL: %w",pair.label,err)}
   if err:=crlpublish.Check(pair.old,pair.issuer,now,false);err!=nil{return nil,nil,err}
   if err:=crlpublish.RejectRollback(pair.next,pair.old,now);err!=nil{return nil,nil,fmt.Errorf("%s CRL: %w",pair.label,err)}
  }
  if transportIssuer.Equal(batchIssuer)&&!bytes.Equal(t.Raw,b.Raw){return nil,nil,errors.New("same-issuer CRL pair differs; activation not complete")}
  transport,batch=t,b
  return transport,batch,nil
 }
}
