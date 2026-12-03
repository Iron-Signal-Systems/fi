// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.

//go:build windows

package install

import (
    "strings"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/config"
)

func TestCRLAPIApprovedFreshConfigurationAndMutation(t *testing.T) {
    report, _, inputs, _ := approval2OperationalConfigContractState(t)
    settings:=config.CRLAPISettings{
        Bind:"192.0.2.20:8444",BackendAddress:"192.0.2.21",
        ServerCertificateSHA256:strings.Repeat("a",64),
        BackendClientCertificateSHA256:strings.Repeat("b",64),
    }
    inputs.CRLAPI=settings
    working:=report
    plan:=InstallPlan{Mode:"NEW INSTALL"}
    planConfiguration(&plan,&working,inputs)
    if plan.HasBlockers()||plan.HasQuestions(){t.Fatalf("configuration plan: %+v",plan)}
    if working.Config.CRLAPI!=settings{t.Fatal("approved settings lost in plan")}
    value,err:=approval2OperationalConfigValue(working.Config)
    if err!=nil{t.Fatal(err)}
    if value.CRLAPI!=settings{t.Fatal("approved settings lost in typed config")}
    encoded,err:=renderApproval2OperationalConfig(value)
    if err!=nil{t.Fatal(err)}
    parsed,err:=config.Parse(strings.NewReader(string(encoded)))
    if err!=nil{t.Fatal(err)}
    if !sameApproval2OperationalConfig(parsed,value){t.Fatal("approved settings lost during rendering")}
    planCRLAPI(&plan,working)
    if !planTargetMutates(plan,"ACL",crlAPIInstallTarget){t.Fatal("CRL API transaction missing from approved plan")}
    got:=plan.Actions[len(plan.Actions)-1]
    if got.Detail!=crlAPIApprovalDetail(settings,working.Config.SourceID,working.Config.ReceiverName){t.Fatal("approval does not bind exact CRL API inputs")}
    for _, field:=range []string{settings.Bind,settings.BackendAddress,settings.ServerCertificateSHA256,settings.BackendClientCertificateSHA256}{
        if !strings.Contains(got.Detail,field){t.Fatalf("approval missing %s",field)}
    }
    repair:=InstallPlan{Mode:"UPDATE / RECONCILE"}
    planCRLAPI(&repair,working)
    if !repair.HasBlockers(){t.Fatal("non-fresh activation admitted")}
    disabled:=InstallPlan{Mode:"NEW INSTALL"}
    working.Config.CRLAPI=config.CRLAPISettings{}
    planCRLAPI(&disabled,working)
    if len(disabled.Actions)!=0{t.Fatal("disabled CRL API unexpectedly planned mutation")}
}
