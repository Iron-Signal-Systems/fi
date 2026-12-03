//go:build freebsd

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.
package main

import (
 "bytes"
 "context"
 "crypto/sha256"
 "crypto/tls"
 "crypto/x509"
 "errors"
 "flag"
 "fmt"
 "io"
 "os"
 "os/signal"
 "path/filepath"
 "syscall"
 "golang.org/x/sys/unix"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/crlpublish"
 "github.com/Iron-Signal-Systems/fi/go/internal/crlpull"
 "github.com/Iron-Signal-Systems/fi/go/internal/receivertrust"
)

type settings struct {
 configRoot, store, cert, key string
 seed, recover string
 port, workers int
 interval, retry, timeout time.Duration
 apply, watch bool
}

func main(){if err:=run();err!=nil{fmt.Fprintln(os.Stderr,"FI CRL MANAGER STOP:",err);os.Exit(1)}}

func secureDir(path string)error{
 if !filepath.IsAbs(path)||filepath.Clean(path)!=path||path=="/"{return errors.New("canonical absolute directory required")}
 for p:=path;p!="/";p=filepath.Dir(p){
  st,err:=os.Lstat(p);if err!=nil{return err}
  if !st.IsDir()||st.Mode().Perm()&0022!=0||st.Sys().(*syscall.Stat_t).Uid!=0{return fmt.Errorf("unsafe root-owned directory: %s",p)}
 }
 return nil
}

func protectedFile(path string, private bool)error{
 if err:=secureDir(filepath.Dir(path));err!=nil{return err}
 st,err:=os.Lstat(path);if err!=nil{return err}
 if !st.Mode().IsRegular()||st.Mode().Perm()&0022!=0||st.Sys().(*syscall.Stat_t).Uid!=0||st.Sys().(*syscall.Stat_t).Nlink!=1{return fmt.Errorf("unsafe root-owned file: %s",path)}
 if private && st.Mode().Perm()&0077!=0{return fmt.Errorf("private key must be root-only: %s",path)}
 return nil
}

func readCurrent(path string)(*x509.RevocationList,error){
 if err:=protectedFile(path,false);err!=nil{return nil,err}
 st,err:=os.Lstat(path);if err!=nil{return nil,err}
 if !st.Mode().IsRegular()||st.Mode().Perm()&0022!=0||st.Sys().(*syscall.Stat_t).Uid!=0||st.Sys().(*syscall.Stat_t).Nlink!=1{return nil,fmt.Errorf("unsafe CRL store file: %s",path)}
 f,err:=os.Open(path);if err!=nil{return nil,err};defer f.Close()
 raw,err:=io.ReadAll(io.LimitReader(f,6<<20));if err!=nil{return nil,err}
 if len(raw)>=6<<20{return nil,errors.New("CRL store size exceeded")}
 return crlpublish.Parse(raw)
}

func activate(path string,next,previous *x509.RevocationList,issuer *x509.Certificate)error{
 now:=time.Now()
 if err:=crlpublish.Check(next,issuer,now,true);err!=nil{return err}
 current,err:=readCurrent(path);if err!=nil{return err}
 if !bytes.Equal(current.Raw,previous.Raw){return errors.New("installed CRL changed during poll")}
 if err:=crlpublish.RejectRollback(next,current,now);err!=nil{return err}
 pemBytes,err:=crlpublish.PEM(next.Raw);if err!=nil{return err}
 f,err:=os.CreateTemp(filepath.Dir(path),".crl-stage-");if err!=nil{return err}
 tmp:=f.Name();defer os.Remove(tmp);defer f.Close()
 if err=f.Chmod(0644);err!=nil{return err}
 if _,err=f.Write(pemBytes);err!=nil{return err}
 if err=f.Sync();err!=nil{return err}
 if err=f.Close();err!=nil{return err}
 if err=os.Rename(tmp,path);err!=nil{return err}
 d,err:=os.Open(filepath.Dir(path));if err!=nil{return err};defer d.Close()
 if err=d.Sync();err!=nil{return err}
 final,err:=readCurrent(path);if err!=nil{return err}
 if !bytes.Equal(final.Raw,next.Raw){return errors.New("CRL activation readback mismatch")}
 return nil
}

func issuers(c settings)(root,issuer,batch *x509.Certificate,err error){
 trust:=filepath.Join(c.configRoot,"pki","trust")
 for _,name:=range []string{"fi-root-ca.crt.pem","fi-transport-ca.crt.pem","fi-batch-signing-ca.crt.pem"}{if err=protectedFile(filepath.Join(trust,name),false);err!=nil{return}}
 root,err=receivertrust.LoadCertificate(filepath.Join(trust,"fi-root-ca.crt.pem"));if err!=nil{return}
 issuer,err=receivertrust.LoadCertificate(filepath.Join(trust,"fi-transport-ca.crt.pem"));if err!=nil{return}
 batch,err=receivertrust.LoadCertificate(filepath.Join(trust,"fi-batch-signing-ca.crt.pem"));if err!=nil{return}
 if !issuer.Equal(batch){err=errors.New("distinct batch issuer requires its own CRL endpoint");return}
 if err=receivertrust.ValidateIssuingCAStructure(issuer);err!=nil{return}
 if err=issuer.CheckSignatureFrom(root);err!=nil{return}
 return
}

func cycle(ctx context.Context,c settings)error{
 trust:=filepath.Join(c.configRoot,"pki","trust")
 if err:=secureDir(trust);err!=nil{return err}
 registryDir:=filepath.Join(c.configRoot,"sources")
 if err:=secureDir(registryDir);err!=nil{return err}
 root,issuer,batch,err:=issuers(c);if err!=nil{return err}
 entries,err:=os.ReadDir(registryDir);if err!=nil{return err}
 for _,entry:=range entries{if err=protectedFile(filepath.Join(registryDir,entry.Name()),false);err!=nil{return err}}
 registry,err:=receivertrust.LoadSourceRegistry(registryDir,issuer,batch);if err!=nil{return err}
 path:=filepath.Join(c.store,crlpublish.StoreName(issuer))
 current,err:=readCurrent(path);if err!=nil{return fmt.Errorf("verified CRL seed required: %w",err)}
 if err=crlpublish.Check(current,issuer,time.Now(),false);err!=nil{return err}
 fmt.Printf("FI CRL INSTALLED number=%s sha256=%x expires=%s\n",current.Number,sha256.Sum256(current.Raw),current.NextUpdate.UTC().Format(time.RFC3339))
 remain:=time.Until(current.NextUpdate)
 if remain<=0{fmt.Println("FI CRL EXPIRED evidence_fail_closed=true");return errors.New("installed CRL expired; signed offline recovery required")}
 if remain<=24*time.Hour{fmt.Println("FI CRL EXPIRY CRITICAL less_than_24h=true")}else if remain<=48*time.Hour{fmt.Println("FI CRL EXPIRY WARNING less_than_48h=true")}
 if err=protectedFile(c.cert,false);err!=nil{return err}
 if err=protectedFile(c.key,true);err!=nil{return err}
 cert,err:=tls.LoadX509KeyPair(c.cert,c.key);if err!=nil{return err}
 result,err:=crlpull.Poll(ctx,crlpull.Policy{Root:root,Issuer:issuer,Installed:current,ClientCertificate:cert,Port:c.port,Workers:c.workers,Timeout:c.timeout},registry)
 for source,e:=range result.Failures{fmt.Printf("FI CRL SOURCE FAILED source=%q error=%q\n",source,e.Error())}
 if err!=nil{return err}
 next:=result.Newest.CRL
 if bytes.Equal(current.Raw,next.Raw){fmt.Printf("FI CRL NOCHANGE source=%q verified_sources=%d number=%s\n",result.Newest.SourceID,result.Successful,next.Number);return nil}
 fmt.Printf("FI CRL CANDIDATE source=%q number=%s sha256=%x expires=%s\n",result.Newest.SourceID,next.Number,sha256.Sum256(next.Raw),next.NextUpdate.UTC().Format(time.RFC3339))
 if !c.apply{fmt.Println("FI CRL DRY RUN no_mutation=true");return nil}
 if err:=ctx.Err();err!=nil{return err}
 // Recheck enrollment immediately before activation; do not accept a
 // candidate from a removed, disabled or re-pinned source.
 if err:=secureDir(registryDir);err!=nil{return err}
 latestEntries,err:=os.ReadDir(registryDir);if err!=nil{return err}
 for _,entry:=range latestEntries{if err=protectedFile(filepath.Join(registryDir,entry.Name()),false);err!=nil{return err}}
 latest,err:=receivertrust.LoadSourceRegistry(registryDir,issuer,batch);if err!=nil{return err}
 // Reject any authority change, not only changes to the selected source:
 // a new or re-pinned peer may alter the signed conflict decision.
 if latest.Len()!=registry.Len(){return errors.New("source registry changed during poll")}
 for _,entry:=range registry.Authorizations(){v,ok:=latest.Lookup(entry.SourceID);if !ok||v!=entry{return errors.New("source registry changed during poll")}}
 latestRoot,latestIssuer,latestBatch,err:=issuers(c);if err!=nil{return err}
 if !root.Equal(latestRoot)||!issuer.Equal(latestIssuer)||!batch.Equal(latestBatch){return errors.New("issuing trust changed during poll")}
 before,ok:=registry.Lookup(result.Newest.SourceID);if !ok{return errors.New("candidate not in original registry")}
 after,ok:=latest.Lookup(result.Newest.SourceID);if !ok||!after.Enabled||after!=before{return errors.New("candidate enrollment changed during poll")}
 if err=activate(path,next,current,issuer);err!=nil{return err}
 fmt.Printf("FI CRL ACTIVATED number=%s sha256=%x\n",next.Number,sha256.Sum256(next.Raw))
 return nil
}

func run()error{
 var c settings
 flag.StringVar(&c.configRoot,"config-root","","jail-local read-only public trust and source registry root")
 flag.StringVar(&c.store,"store","","dedicated writable CRL jail mount, read-only in consumer jails")
 flag.StringVar(&c.cert,"client-cert","","existing authorized TLS client certificate PEM")
 flag.StringVar(&c.key,"client-key","","existing authorized TLS client key PEM")
 flag.StringVar(&c.seed,"seed","","verify and initialize a new store from a local CA-signed CRL")
 flag.StringVar(&c.recover,"recover-from","","verify and replace an installed CRL using a separately obtained local CA-signed CRL")
 flag.IntVar(&c.port,"port",8444,"registered Windows CRL HTTPS port")
 flag.IntVar(&c.workers,"workers",4,"concurrent source queries (1-32)")
 flag.DurationVar(&c.interval,"interval",5*time.Minute,"successful polling interval")
 flag.DurationVar(&c.retry,"retry",time.Minute,"failure retry interval")
 flag.DurationVar(&c.timeout,"timeout",5*time.Second,"per-source timeout")
 flag.BoolVar(&c.apply,"apply",false,"activate validated newer CRLs")
 flag.BoolVar(&c.watch,"watch",false,"run continuous polling")
 flag.Parse()
 offline:=c.seed!=""||c.recover!=""
 if flag.NArg()!=0||c.seed!=""&&c.recover!=""||offline&&c.watch||!offline&&(c.cert==""||c.key=="")||c.interval<time.Minute||c.retry<time.Minute||c.watch&&!c.apply{return errors.New("explicit config/store/client identity or one offline operation and valid intervals required; watch requires apply")}
 if os.Geteuid()!=0{return errors.New("fi-crl jail root required")}
 jailed,err:=unix.SysctlUint32("security.jail.jailed");if err!=nil{return fmt.Errorf("host jail status: %w",err)}
 if jailed!=1{return errors.New("CRL manager requires the dedicated fi-crl jail, not the host")}
 host,err:=os.Hostname();if err!=nil{return err}
 if host!="fi-crl"{return errors.New("CRL manager requires jail hostname fi-crl")}
 if c.configRoot!="/usr/local/etc/fi-crl-trust"||c.store!="/var/db/fi-crl"{return errors.New("dedicated CRL jail mount paths required")}
 if err:=secureDir(c.configRoot);err!=nil{return err}
 if err:=secureDir(c.store);err!=nil{return err}
 rel,err:=filepath.Rel(c.configRoot,c.store);if err!=nil{return err}
 if rel=="." || filepath.IsLocal(rel){return errors.New("CRL store must be outside immutable configuration tree")}
 // Lock the dedicated store directory, not any immutable trust or evidence
 // directory. No lock-file creation or mutation is needed for dry-run.
 d,err:=os.Open(c.store);if err!=nil{return err};defer d.Close()
 if err=syscall.Flock(int(d.Fd()),syscall.LOCK_EX|syscall.LOCK_NB);err!=nil{return fmt.Errorf("CRL manager already active: %w",err)}
 defer syscall.Flock(int(d.Fd()),syscall.LOCK_UN)
 if offline{return offlineOperation(c)}
 ctx,stop:=signal.NotifyContext(context.Background(),os.Interrupt,syscall.SIGTERM);defer stop()
 for{
  err:=cycle(ctx,c)
  if !c.watch{return err}
  if ctx.Err()!=nil{return nil}
  delay:=c.interval
  if err!=nil{fmt.Printf("FI CRL POLL FAILED error=%q\n",err.Error());delay=c.retry}
  timer:=time.NewTimer(delay)
  select{case <-ctx.Done():timer.Stop();return nil;case <-timer.C:}
 }
}

// offlineOperation is an explicit break-glass path for expired trust. It
// never opens a network connection or weakens TLS/evidence validation.
func offlineOperation(c settings)error{
 _,issuer,_,err:=issuers(c);if err!=nil{return err}
 path:=filepath.Join(c.store,crlpublish.StoreName(issuer))
 input:=c.seed;if input==""{input=c.recover}
 next,err:=readCurrent(input);if err!=nil{return err}
 if err=crlpublish.Check(next,issuer,time.Now(),true);err!=nil{return err}
 if c.recover!=""{
  current,err:=readCurrent(path);if err!=nil{return err}
  if err=crlpublish.Check(current,issuer,time.Now(),false);err!=nil{return err}
  if err=crlpublish.RejectRollback(next,current,time.Now());err!=nil{return err}
  if c.apply&&!bytes.Equal(next.Raw,current.Raw){if err=activate(path,next,current,issuer);err!=nil{return err}}
 }else{
  // Require the seed to be byte-identical to both immutable original
  // transport and batch CRLs; never initialize from an arbitrary older CRL.
  for _,name:=range []string{"fi-transport-ca.crl.pem","fi-batch-signing-ca.crl.pem"}{
   old,err:=readCurrent(filepath.Join(c.configRoot,"pki","trust",name));if err!=nil{return err}
   if err=crlpublish.Check(old,issuer,time.Now(),true);err!=nil{return err}
   if !bytes.Equal(old.Raw,next.Raw){return errors.New("seed differs from installed immutable trust")}
  }
  if _,err=os.Lstat(path);!os.IsNotExist(err){return errors.New("seed destination already exists or cannot be inspected")}
  if c.apply{
   content,err:=crlpublish.PEM(next.Raw);if err!=nil{return err}
   f,err:=os.CreateTemp(c.store,".crl-seed-");if err!=nil{return err}
   tmp:=f.Name();defer os.Remove(tmp);defer f.Close()
   if err=f.Chmod(0644);err!=nil{return err}
   if _,err=f.Write(content);err!=nil{return err}
   if err=f.Sync();err!=nil{return err}
   if err=f.Close();err!=nil{return err}
   // Link is atomic and refuses replacement of an existing store file.
   if err=os.Link(tmp,path);err!=nil{return err}
   if err=os.Remove(tmp);err!=nil{return err}
   d,err:=os.Open(c.store);if err!=nil{return err};defer d.Close()
   if err=d.Sync();err!=nil{return err}
   final,err:=readCurrent(path);if err!=nil{return err}
   if !bytes.Equal(final.Raw,next.Raw){return errors.New("seed readback mismatch")}
  }
 }
 fmt.Printf("FI CRL OFFLINE VERIFIED applied=%t number=%s sha256=%x path=%s expires=%s\n",c.apply,next.Number,sha256.Sum256(next.Raw),path,next.NextUpdate.UTC().Format(time.RFC3339))
 return nil
}
