// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.
//go:build windows

package install

import (
 "bytes"
 "errors"
 "fmt"
 "os"
 "net"
 "time"
 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/certstore"
)

// PreflightFreshCRLAPI is read-only and runs before REPLACE. The new
// dedicated machine identity is explicitly selected, never an evidence key.
func PreflightFreshCRLAPI(path string)error{
 if path==""{return errors.New("fresh installation requires -config with CRL HTTPS bind, backend address and dedicated server certificate SHA256")}
 raw,err:=os.ReadFile(path);if err!=nil{return err}
 c,err:=config.ParseDeploymentProposal(bytes.NewReader(raw));if err!=nil{return err}
 if !c.CRLAPI.Configured(){return errors.New("required CRL HTTPS settings missing: crl.api_bind, crl.api_backend_address, crl.api_server_cert_sha256")}
 if err:=c.CRLAPI.Validate();err!=nil{return err}
 if err:=verifyCRLLocalBind(c.CRLAPI.Bind);err!=nil{return err}
 scope,err:=crlAPIFirewallScopeFor(c.CRLAPI);if err!=nil{return err}
 if err:=runCRLAPIFirewall(scope,"preflight","");err!=nil{return err}
 pin:=c.CRLAPI.ServerCertificateSHA256
 leaf,err:=certstore.LoadLocalMachineCertificate(certstore.StoreMy,pin)
 if err!=nil{return fmt.Errorf("dedicated CRL HTTPS server certificate not installed: %w",err)}
 if err:=validateCRLAPIServerRole(leaf,c.Source.ID);err!=nil{return err}
 now:=time.Now()
 if now.Before(leaf.NotBefore)||now.After(leaf.NotAfter){return errors.New("CRL HTTPS certificate outside validity period")}
 if err:=verifyLocalMachineCNGPrivateKeyContract(pin);err!=nil{return err}
 if err:=verifyLocalMachineCertificateTrust(pin);err!=nil{return fmt.Errorf("CRL HTTPS server chain: %w",err)}
 return nil
}

func verifyCRLLocalBind(bind string)error{
 host,_,err:=net.SplitHostPort(bind);if err!=nil{return err}
 ips,err:=net.InterfaceAddrs();if err!=nil{return err}
 for _,addr:=range ips{ip,_,err:=net.ParseCIDR(addr.String());if err==nil&&ip.Equal(net.ParseIP(host)){return nil}}
 return errors.New("CRL bind IP is not assigned to this Windows host")
}
