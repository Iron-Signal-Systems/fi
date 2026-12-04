// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by repository LICENSE.

//go:build windows

package main

import (
 "bytes"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/install"
)

func TestAutomaticCRLApprovalBindsOnlyVerifiedPin(t *testing.T){
 before:=install.PlanInputs{CRLAPI:config.CRLAPISettings{Bind:"192.0.2.20:8444",BackendAddress:"192.0.2.21",ServerCertificateSHA256:"auto"}}
 after:=before
 var err error
 after.CRLAPI,err=before.CRLAPI.ResolveAutomaticCertificate(strings.Repeat("a",64))
 if err!=nil{t.Fatal(err)}
 action:=install.PlanAction{Action:"RECONCILE",Authority:"ACL",Target:"FI CRL API dedicated key and scoped firewall",Detail:"fresh install; source=host.example receiver=receiver.example bind=192.0.2.20:8444 backend=192.0.2.21 server_sha256=auto; exact refresher Read ACL and Domain service/program TCP rule before start"}
 plan:=install.InstallPlan{Actions:[]install.PlanAction{{Action:"RECONCILE",Authority:"PKI",Target:"FI transport PKI"},action}}
 accepted,err:=approveWholeInstall(strings.NewReader("APPROVE\n"),&bytes.Buffer{},install.Report{},plan,nil)
 if err!=nil{t.Fatal(err)}
 changed:=after
 changed.CRLAPI.BackendAddress="192.0.2.22"
 if err:=accepted.bindDerivedCRLCertificate(before,changed);err==nil{t.Fatal("approved different backend")}
 changed=after
 changed.CRLAPI.Bind="192.0.2.20:8445"
 if err:=accepted.bindDerivedCRLCertificate(before,changed);err==nil{t.Fatal("approved different bind")}
 if err:=accepted.bindDerivedCRLCertificate(before,after);err!=nil{t.Fatal(err)}
 post:=action
 post.Detail=strings.Replace(post.Detail,"server_sha256=auto;","server_sha256="+after.CRLAPI.ServerCertificateSHA256+";",1)
 if err:=accepted.verifyPostPKIPlan(install.InstallPlan{Actions:[]install.PlanAction{post}});err!=nil{t.Fatal(err)}
 for _,detail:=range []string{
  action.Detail,
  strings.Replace(post.Detail,after.CRLAPI.ServerCertificateSHA256,strings.Repeat("b",64),1),
  strings.Replace(post.Detail,"backend=192.0.2.21","backend=192.0.2.22",1),
  strings.Replace(post.Detail,"Domain service/program","Any program",1),
 }{
  drift:=post;drift.Detail=detail
  if err:=accepted.verifyPostPKIPlan(install.InstallPlan{Actions:[]install.PlanAction{drift}});err==nil{t.Fatalf("accepted unauthorized post-PKI drift: %s",detail)}
 }
 if err:=accepted.bindDerivedCRLCertificate(before,after);err==nil{t.Fatal("allowed repeated derivation")}
}
