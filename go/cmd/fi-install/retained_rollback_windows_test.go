// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//go:build windows

package main

import (
    "os"
    "path/filepath"
    "strings"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/windows/install"
)

func testFailedFIv1RollbackTree(t *testing.T) string {
    t.Helper()
    root:=filepath.Join(t.TempDir(),"FI")
    for _,relative:=range []string{
        filepath.Join("custody","volumes","volume-test"),
        filepath.Join("custody","state","root-evaluations","root-test"),
        filepath.Join("custody","stage","generations"),
        "install",
        "state",
    } {
        if err:=os.MkdirAll(filepath.Join(root,relative),0700);err!=nil{t.Fatal(err)}
    }
    for name,data:=range map[string]string{
        filepath.Join("custody","volumes","volume-test","capture-owner.lock"):"",
        filepath.Join("custody","state","root-evaluations","root-test","events.jsonl"):"saved",
        filepath.Join("custody","stage","generations",".fi-generation-build"):"1",
        filepath.Join("state","windows-security.json"):"saved",
        filepath.Join("state","windows-security-local-operations.jsonl"):"saved",
        filepath.Join("install","install.log"):"failure",
    } {
        if err:=os.WriteFile(filepath.Join(root,name),[]byte(data),0600);err!=nil{t.Fatal(err)}
    }
    return root
}

func TestFIv1FailedApproval2EvidenceInventoryPreservesEveryOriginalFile(t *testing.T) {
    root:=testFailedFIv1RollbackTree(t)
    count,err:=inspectFailedFIOnlyRollbackEvidence(root)
    if err!=nil{t.Fatal(err)}
    if count!=17{t.Fatalf("unexpected inventory count %d",count)}
    if _,err:=os.Stat(filepath.Join(root,"state","windows-security.json"));err!=nil{
        t.Fatalf("read-only inventory changed retained FI Windows Security evidence: %v",err)
    }
}

func TestFIv1FailedApproval2EvidenceInventoryRejectsForeignEntry(t *testing.T) {
    root:=testFailedFIv1RollbackTree(t)
    if err:=os.Mkdir(filepath.Join(root,"unknown-data"),0700);err!=nil{t.Fatal(err)}
    _,err:=inspectFailedFIOnlyRollbackEvidence(root)
    if err==nil||!strings.Contains(err.Error(),"only custody or custody/install/state"){
        t.Fatalf("unknown FI root must fail closed, got %v",err)
    }
    if _,err:=os.Stat(filepath.Join(root,"unknown-data"));err!=nil{
        t.Fatalf("failure must not delete or rename unknown evidence: %v",err)
    }
}

func TestFIv1FailedApproval2EvidenceInventoryRejectsMissingState(t *testing.T) {
    root:=testFailedFIv1RollbackTree(t)
    if err:=os.RemoveAll(filepath.Join(root,"state"));err!=nil{t.Fatal(err)}
    if _,err:=inspectFailedFIOnlyRollbackEvidence(root);err==nil{
        t.Fatal("incomplete rollback-tree layout was accepted")
    }
}

func TestFIv1InterruptedReplacementCustodyOnlyRetainedWithoutDeletingEvidence(t *testing.T){
 root:=testFailedFIv1RollbackTree(t)
 for _,name:=range []string{"install","state"}{
  if err:=os.RemoveAll(filepath.Join(root,name));err!=nil{t.Fatal(err)}
 }
 retainedFile:=filepath.Join(root,"custody","volumes","volume-test","capture-owner.lock")
 prior,err:=os.ReadFile(retainedFile);if err!=nil{t.Fatal(err)}
 count,err:=inspectFailedFIOnlyRollbackEvidence(root)
 if err!=nil||count<3{t.Fatalf("protected custody-only evidence rejected: %d, %v",count,err)}
 present,err:=fiDataRootHasInstalledState(root)
 if err!=nil||!present{t.Fatalf("custody-only remnant wrongly classified clean: present=%t, err=%v",present,err)}
 after,err:=os.ReadFile(retainedFile);if err!=nil||string(after)!=string(prior){
  t.Fatalf("read-only interrupted-replace inspection changed custody file: %v",err)
 }
}

func TestFIv1InterruptedReplaceRefusesUnknownOrExtraRemnants(t *testing.T){
 for _,extra:=range []string{"unknown","install","state"}{
  t.Run(extra,func(t *testing.T){
   root:=testFailedFIv1RollbackTree(t)
   for _,name:=range []string{"install","state"}{
    if err:=os.RemoveAll(filepath.Join(root,name));err!=nil{t.Fatal(err)}
   }
   if err:=os.Mkdir(filepath.Join(root,extra),0700);err!=nil{t.Fatal(err)}
   if _,err:=inspectFailedFIOnlyRollbackEvidence(root);err==nil{
    t.Fatal("mixed or foreign partial replacement remnants were accepted for archive")
   }
  })
 }
}

func TestFIv1CustodyOnlyExceptionDoesNotRelaxOrdinarySACLStartup(t *testing.T){
 root:=testFailedFIv1RollbackTree(t)
 for _,name:=range []string{"install","state"}{
  if err:=os.RemoveAll(filepath.Join(root,name));err!=nil{t.Fatal(err)}
 }
 t.Setenv("ProgramData",filepath.Dir(root))
 if _,err:=inspectFailedFIOnlyRollbackEvidence(root);err!=nil{
  t.Fatalf("custody-only archival inventory failed: %v",err)
 }
 // Ordinary installer startup must still reject an existing FI root when
 // original FI/state is missing. Only the explicit archived-replacement
 // recovery function has a narrowly authorized exception.
 if err:=install.RecoverPendingWindowsSACLTransactions();err==nil{
  t.Fatal("normal SACL startup gate accepted custody-only missing state")
 }
}

func TestFIv1FailedApproval2PreservesPrivilegedSACLAuditEvidenceOnRecovery(t *testing.T) {
    for _,custodyOnly := range []bool{false, true} {
        name := "complete rollback"
        if custodyOnly {name="interrupted replacement"}
        t.Run(name,func(t *testing.T) {
            root := testFailedFIv1RollbackTree(t)
            audit := filepath.Join(root,"privileged-access")
            if err := os.Mkdir(audit,0700);err!=nil{t.Fatal(err)}
            path := filepath.Join(audit,"server-baseline-sacl.jsonl")
            payload := []byte("original privileged SACL audit evidence")
            if err := os.WriteFile(path,payload,0600);err!=nil{t.Fatal(err)}
            if custodyOnly {
                for _,sub := range []string{"install","state"} {
                    if err:=os.RemoveAll(filepath.Join(root,sub));err!=nil{t.Fatal(err)}
                }
                present,err:=fiDataRootHasInstalledState(root)
                if err!=nil || !present {
                    t.Fatalf("retained custody + audit incorrectly classified fresh: %v, %v",present,err)
                }
            }
            count,err:=inspectFailedFIOnlyRollbackEvidence(root)
            if err!=nil || count<4 {
                t.Fatalf("FI-owned SACL audit evidence recovery blocked: %d, %v",count,err)
            }
            actual,err:=os.ReadFile(path)
            if err!=nil || string(actual)!=string(payload) {
                t.Fatalf("inventory modified original SACL audit evidence: %q, %v",actual,err)
            }
            // Even in custody-only mode, an additional unexpected tree
            // remains forbidden and must not be archived automatically.
            extra:=filepath.Join(root,"unrecognized")
            if err:=os.Mkdir(extra,0700);err!=nil{t.Fatal(err)}
            if _,err:=inspectFailedFIOnlyRollbackEvidence(root);err==nil {
                t.Fatal("unexpected recovery directory accepted")
            }
        })
    }
}
