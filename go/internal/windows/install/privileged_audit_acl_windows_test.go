// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import (
 "path/filepath"
 "strings"
 "testing"
)

func TestFIv1PrivilegedAuditStoragePlannedOutsideCollectorCustody(t *testing.T){
 programData:=t.TempDir()
 t.Setenv("ProgramData",programData)
 fiRoot:=filepath.Join(programData,"FI")
 custody:=filepath.Join(fiRoot,"custody")
 audit:=filepath.Join(fiRoot,"privileged-access")
 proposal:=ConfigState{
  Path:filepath.Join(fiRoot,"config","fi.conf"),
  USNMode:"volume-source-v1",
  CustodyRoot:custody,
  USNCaptureDir:filepath.Join(custody,"volumes"),
  SpoolDir:filepath.Join(custody,"spool"),
  StageDir:filepath.Join(custody,"stage"),
  StateDir:filepath.Join(custody,"state"),
 }
 dirs,err:=approval2OperationalDirectoryPaths(proposal,approval1PKIHandoff{})
 if err!=nil{t.Fatal(err)}
 found:=false
 for _,p:=range dirs{
  if strings.EqualFold(filepath.Clean(p),filepath.Clean(audit)){found=true}
 }
 if !found{t.Fatalf("installer did not create dedicated FIUSNReader audit root: %v",dirs)}
 if !strings.EqualFold(privilegedAuditDirectoryTarget(),audit){
  t.Fatalf("installer and helper disagree on audit root: %q",privilegedAuditDirectoryTarget())
 }
 plan:=plannedACLTargets(Report{Config:proposal})
 found=false
 for _,item:=range plan{
  if item.Label==privilegedAuditDirectoryACLLabel&&strings.EqualFold(item.Path,audit){found=true}
 }
 if !found{t.Fatal("new audit root missing from signed installer ACL planning")}
 if !aclTargetAbsenceRepairable(privilegedAuditDirectoryACLLabel){
  t.Fatal("new audit root cannot be provisioned from a completely FI-free host")
 }
 proposal.CustodyRoot=fiRoot
 if _,err:=approval2OperationalDirectoryPaths(proposal,approval1PKIHandoff{});err==nil{
  t.Fatal("FIUSNReader privileged audit directory placed inside source custody")
 }
}

func TestFIv1PrivilegedAuditAllowsOnlyUSNReaderWriter(t *testing.T){
 const helper=`ISS\gFI-USN-FS22B$`
 const collector=`ISS\gFI-FS22B$`
 valid:=ACLState{
  Label:privilegedAuditDirectoryACLLabel,
  Owner:`BUILTIN\Administrators`,Protected:true,
  Entries:[]ACLEntry{
   {Account:`BUILTIN\Administrators`,Type:"ALLOW",Mask:fileReadExecuteMask},
   {Account:`NT AUTHORITY\SYSTEM`,Type:"ALLOW",Mask:fileReadExecuteMask},
   {Account:helper,Type:"ALLOW",Mask:fileModifyMask},
  },
 }
 check:=func(acl ACLState)bool{
  report:=Report{ACLs:[]ACLState{acl}}
  evaluateFirstReleaseNativeCustodyACL(&report,privilegedAuditDirectoryACLLabel,helper)
  result,found:=findCheck(report,privilegedAuditDirectoryACLLabel+" desired ACL contract")
  return found&&result.Status==checkPass
 }
 if !check(valid){t.Fatal("dedicated FIUSNReader audit ACL rejected")}
 for _,tc:=range []struct{name string;change func(*ACLState)}{
  {"collector can write",func(v *ACLState){v.Entries=append(v.Entries,ACLEntry{Account:collector,Type:"ALLOW",Mask:fileModifyMask})}},
  {"system can write",func(v *ACLState){v.Entries[1].Mask=fileFullControlMask}},
  {"helper can edit ACL",func(v *ACLState){v.Entries[2].Mask|=0x00040000}},
  {"untrusted writer",func(v *ACLState){v.Entries=append(v.Entries,ACLEntry{Account:"Everyone",Type:"ALLOW",Mask:fileModifyMask})}},
  {"unprotected",func(v *ACLState){v.Protected=false}},
 }{
  t.Run(tc.name,func(t *testing.T){
   candidate:=valid
   candidate.Entries=append([]ACLEntry(nil),valid.Entries...)
   tc.change(&candidate)
   if check(candidate){t.Fatal("unexpected write authority to FI privileged audit accepted")}
  })
 }
}

func TestFIv1PrivilegedAuditACLIsActuallyReconciledByApproval2Plan(t *testing.T) {
    t.Setenv("ProgramData", t.TempDir())
    target := privilegedAuditDirectoryTarget()
    config := ConfigState{USNMode: "volume-source-v1",
        CustodyRoot: `C:\ProgramData\FI\custody`,
        StateDir: `C:\ProgramData\FI\custody\state`,
        SpoolDir: `C:\ProgramData\FI\custody\spool`,
        StageDir: `C:\ProgramData\FI\custody\stage`,
        USNCaptureDir: `C:\ProgramData\FI\custody\volumes`,
    }
    actionFor := func(report Report) []PlanAction {
        plan := &InstallPlan{}
        planACLs(plan, report)
        var found []PlanAction
        for _, action := range plan.Actions {
            if action.Authority == "ACL" && strings.EqualFold(action.Target, target) {
                found = append(found, action)
            }
        }
        return found
    }
    missing := actionFor(Report{Config: config})
    if len(missing) != 1 || missing[0].Action != planActionReconcile {
        t.Fatalf("unprovisioned privileged audit ACL was skipped by mutation plan: %+v", missing)
    }

    const helper = `ISS\gFI-USN-FS22B$`
    approved := Report{Config: config, ACLs: []ACLState{{
        Label: privilegedAuditDirectoryACLLabel,
        Path: target, Owner: `BUILTIN\Administrators`, Protected: true,
        Entries: []ACLEntry{
            {Account: `BUILTIN\Administrators`, Type: "ALLOW", Mask: fileReadExecuteMask},
            {Account: `NT AUTHORITY\SYSTEM`, Type: "ALLOW", Mask: fileReadExecuteMask},
            {Account: helper, Type: "ALLOW", Mask: fileModifyMask},
        },
    }}}
    evaluateFirstReleaseNativeCustodyACL(&approved, privilegedAuditDirectoryACLLabel, helper)
    unchanged := actionFor(approved)
    if len(unchanged) != 1 || unchanged[0].Action != planActionNoChange {
        t.Fatalf("correct dedicated helper ACL does not converge: %+v", unchanged)
    }

    // An administrative writer must still be fixed, not accepted as
    // equivalent to the protected helper-only audit custody contract.
    unsafe := approved
    unsafe.ACLs = append([]ACLState(nil), approved.ACLs...)
    unsafe.ACLs[0].Entries = append([]ACLEntry(nil), unsafe.ACLs[0].Entries...)
    unsafe.ACLs[0].Entries[0].Mask = fileFullControlMask
    unsafe.Checks = nil
    evaluateFirstReleaseNativeCustodyACL(&unsafe, privilegedAuditDirectoryACLLabel, helper)
    rejected := actionFor(unsafe)
    if len(rejected) != 1 || rejected[0].Action != planActionReconcile {
        t.Fatalf("administrative write authority was not scheduled for repair: %+v", rejected)
    }
}
