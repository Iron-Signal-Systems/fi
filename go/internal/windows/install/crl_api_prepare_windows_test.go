// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.

//go:build windows

package install

import (
 "bytes"
 "strings"
 "testing"
 "github.com/Iron-Signal-Systems/fi/go/internal/config"
)

func TestPreparedCRLDeploymentPreservesOtherConfiguration(t *testing.T){
 _,_,_,proposal:=approval2OperationalConfigContractState(t)
 original,err:=approval2OperationalConfigValue(proposal);if err!=nil{t.Fatal(err)}
 raw,err:=renderDeploymentOperationalConfig(original);if err!=nil{t.Fatal(err)}
 s:=config.CRLAPISettings{Bind:"192.0.2.20:8444",BackendAddress:"192.0.2.21",ServerCertificateSHA256:strings.Repeat("a",64)}
 out,err:=appendCRLDeploymentSettings(raw,s);if err!=nil{t.Fatal(err)}
 if !bytes.HasPrefix(out,raw){t.Fatal("original configuration changed")}
 parsed,err:=config.ParseDeploymentProposal(bytes.NewReader(out));if err!=nil{t.Fatal(err)}
 original.CRLAPI=s
 if !sameApproval2OperationalConfig(parsed,original){t.Fatal("configuration did not preserve approved inputs")}
 if _,err:=appendCRLDeploymentSettings(out,s);err==nil{t.Fatal("duplicate CRL settings admitted")}
 if _,err:=appendCRLDeploymentSettings(raw,config.CRLAPISettings{});err==nil{t.Fatal("empty CRL settings admitted")}
}
