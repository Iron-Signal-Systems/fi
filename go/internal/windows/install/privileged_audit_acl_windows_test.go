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
