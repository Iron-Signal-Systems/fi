// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.

//go:build windows

package install

import (
    "errors"
    "fmt"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/config"
)

const crlAPIInstallTarget = "FI CRL API dedicated key and scoped firewall"

func crlAPIApprovalDetail(settings config.CRLAPISettings, source, receiver string) string {
    return fmt.Sprintf("fresh install; source=%s receiver=%s bind=%s backend=%s server_sha256=%s client_sha256=%s; exact refresher Read ACL and Domain service/program TCP rule before start",
        source, receiver, settings.Bind, settings.BackendAddress, settings.ServerCertificateSHA256, settings.BackendClientCertificateSHA256)
}

func planCRLAPI(plan *InstallPlan, report Report) {
    settings:=report.Config.CRLAPI
    if !settings.Configured(){return}
    action:=PlanAction{Authority:"ACL",Target:crlAPIInstallTarget,Action:planActionBlocked}
    switch {
    case report.Config.Presence==presenceAbsent && plan.Mode=="NEW INSTALL":
        if err:=settings.Validate();err!=nil{action.Detail=err.Error();break}
        action.Action=planActionReconcile
        action.Detail=crlAPIApprovalDetail(settings,report.Config.SourceID,report.Config.ReceiverName)
    case report.Config.Presence==presencePresent:
        if err:=verifyInstalledCRLAPI(plan.Identities.CRLRefresher);err!=nil{
            action.Detail="existing CRL API security drift; no automatic repair: "+err.Error()
        }else if service,found:=findService(report.Services,"FICRLRefresher");found&&service.State=="Running" {
            scope,err:=crlAPIFirewallScopeFor(settings)
            if err==nil{err=runCRLAPIFirewall(scope,"listener","")}
            if err!=nil{action.Detail="CRL API listener readiness: "+err.Error()}else{
                action.Action=planActionNoChange;action.Detail="exact dedicated CRL API identity, key ACL, effective firewall and SCM-owned listener verified"
            }
        }else{action.Action=planActionNoChange;action.Detail="exact dedicated CRL API identity, key ACL and effective firewall verified; runtime state evaluated by SCM plan"}
    default:
        action.Detail="CRL API requires a fresh install or verified existing configuration"
    }
    plan.Actions=append(plan.Actions,action)
}

func loadCRLAPIInstallConfig()(config.Config,config.TransportTrustConfig,error){
    operational,_,err:=config.LoadDefault()
    if err!=nil{return config.Config{},config.TransportTrustConfig{},err}
    if !operational.CRLAPI.Configured(){return config.Config{},config.TransportTrustConfig{},errors.New("CRL API not configured")}
    if err=operational.CRLAPI.Validate();err!=nil{return config.Config{},config.TransportTrustConfig{},err}
    path,err:=config.DefaultTransportTrustPath()
    if err!=nil{return config.Config{},config.TransportTrustConfig{},err}
    trust,err:=config.LoadTransportTrust(path)
    return operational,trust,err
}

func verifyInstalledCRLAPI(refresher DesiredFIIdentity)error{
    operational,trust,err:=loadCRLAPIInstallConfig();if err!=nil{return err}
    path,err:=inspectCRLAPIIdentity(operational.CRLAPI,operational.Source.ID,trust,time.Now());if err!=nil{return err}
    sid,err:=authoritativeDesiredFIIdentitySID(refresher);if err!=nil{return err}
    state,err:=discoverACL(path,crlAPIKeyACLLabel);if err!=nil{return err}
    granted,err:=inspectCRLAPIKeyACL(state,sid.String());if err!=nil{return err}
    if !granted{return errors.New("CRL API refresher key Read ACE missing")}
    scope,err:=crlAPIFirewallScopeFor(operational.CRLAPI);if err!=nil{return err}
    return runCRLAPIFirewall(scope,"verify","")
}

func applyCRLAPIInstall(plan InstallPlan)(func()error,error){
    if plan.Mode!="NEW INSTALL"{return nil,errors.New("CRL API mutation requires new-install approval")}
    operational,trust,err:=loadCRLAPIInstallConfig();if err!=nil{return nil,err}
    expected:=crlAPIApprovalDetail(operational.CRLAPI,operational.Source.ID,operational.Receiver.Name)
    count:=0
    for _,action:=range plan.Actions{
        if action.Authority=="ACL"&&action.Target==crlAPIInstallTarget&&action.Action==planActionReconcile&&action.Detail==expected{count++}
    }
    if count!=1{return nil,errors.New("exact approved CRL API mutation missing or changed")}
    if err=verifyCRLAPIFirewallService();err!=nil{return nil,err}
    keyRollback,err:=reconcileCRLAPIKeyACL(operational.CRLAPI,operational.Source.ID,trust,plan.Identities.CRLRefresher)
    if err!=nil{return nil,err}
    firewallRollback,err:=createCRLAPIFirewall(operational.CRLAPI)
    if err!=nil{return nil,errors.Join(err,keyRollback())}
    rollback:=func()error{return errors.Join(firewallRollback(),keyRollback())}
    if err=verifyInstalledCRLAPI(plan.Identities.CRLRefresher);err!=nil{return nil,errors.Join(err,rollback())}
    return rollback,nil
}
