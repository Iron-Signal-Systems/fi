// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
 "errors"
 "fmt"
 "path/filepath"
 "strings"

 "golang.org/x/sys/windows"
)

type BoundedRootInstallObject struct{
 Spec BoundedRootSpec
 SDDL string
}
type BoundedRootWitness struct{
 Spec BoundedRootSpec
 Identity IndependentObjectWitness
 VolumeGUID string
}

// BoundedRootInstallPlan describes exact protected root ACLs. Children
// still require separate provisioning and readback before activation.
func BoundedRootInstallPlan(working []BoundedRootSpec,pool BoundedRootSpec,s IndependentWriterSIDs)([]BoundedRootInstallObject,error){
 if err:=s.validate();err!=nil{return nil,err}
 if s.Security==""{return nil,errors.New("FI bounded roots require four producer identities")}
 specs,err:=BoundedRootInventory(working,pool)
 if err!=nil{return nil,err}
 out:=make([]BoundedRootInstallObject,0,len(specs))
 for _,spec:=range specs{
  var sddl string
  switch spec.Role{
  case BoundedWorkingRoot:sddl,err=IndependentParentSDDL(s,"",ACLAnchorParent)
  case BoundedSenderPool:sddl,err=IndependentLeafSDDL(s,ServerProducer,ACLSenderStage)
  default:return nil,errors.New("FI bounded root role invalid")
  }
  if err!=nil{return nil,err}
  out=append(out,BoundedRootInstallObject{Spec:spec,SDDL:sddl})
 }
 return out,nil
}

// Prove the entire ancestry from the actual drive root, holding native
// non-reparse handles without share-delete until the leaf ACL is read.
// Reject mount-point traversal, SUBST subdirectory aliases and short names.
func openBoundedRoot(path string)(IndependentObjectWitness,CustodyACLWitness,string,error){
 var zero IndependentObjectWitness
 var acl CustodyACLWitness
 normalized,err:=normalizeWindowsDirectory(path)
 if err!=nil{return zero,acl,"",err}
 root:=normalized[:3]
 h,drive,err:=openIndependentObject(root,true,false)
 if err!=nil{return zero,acl,"",err}
 handles:=[]windows.Handle{h}
 defer func(){for i:=len(handles)-1;i>=0;i--{_ =windows.CloseHandle(handles[i])}}()
 n:=strings.Index(drive.FinalPath,"}\\")
 if n<0||len(drive.FinalPath)!=n+2{return zero,acl,"",errors.New("FI bounded drive root aliases a subdirectory")}
 guid:=strings.ToLower(drive.FinalPath)
 expected:=drive.FinalPath
 current:=root
 parts:=strings.Split(normalized[3:],"\\")
 for i,part:=range parts{
  current=filepath.Join(current,part)
  expected=strings.TrimRight(expected,"\\")+"\\"+part
  last:=i==len(parts)-1
  child,w,err:=openIndependentObject(current,true,last)
  if err!=nil{return zero,acl,"",err}
  handles=append(handles,child)
  if w.VolumeSerial!=drive.VolumeSerial||!strings.EqualFold(w.FinalPath,expected)||w.FileIndex==0{
   return zero,acl,"",fmt.Errorf("FI bounded storage native ancestry differs at %q",current)
  }
  if !last{continue}
  sd,err:=windows.GetSecurityInfo(child,windows.SE_FILE_OBJECT,windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
  if err!=nil{return zero,acl,"",err}
  acl,digest,err:=decodeCustodyACLWitness(sd)
  if err!=nil{return zero,acl,"",err}
  w.ACLSHA256=digest
  return w,acl,guid,nil
 }
 return zero,acl,"",errors.New("FI bounded root path missing leaf")
}

// InspectBoundedRootInventory verifies exact native roots and ACLs.
// A pool may share a volume, but not alias or overlap a working root.
// This is readback evidence, not authority to exclude source records.
func InspectBoundedRootInventory(working []BoundedRootSpec,pool BoundedRootSpec,s IndependentWriterSIDs)([]BoundedRootWitness,error){
 plan,err:=BoundedRootInstallPlan(working,pool,s)
 if err!=nil{return nil,err}
 out:=make([]BoundedRootWitness,0,len(plan))
 workingGUIDs:=map[string]bool{}
 for _,o:=range plan{
  w,acl,guid,err:=openBoundedRoot(o.Spec.Path)
  if err!=nil{return nil,fmt.Errorf("FI bounded native root %s: %w",o.Spec.Path,err)}
  switch o.Spec.Role{
  case BoundedWorkingRoot:
   if err:=ValidateIndependentParentACL(acl,s,"",ACLAnchorParent);err!=nil{return nil,err}
   if workingGUIDs[guid]{return nil,errors.New("FI working drive aliases another configured physical volume")}
   workingGUIDs[guid]=true
  case BoundedSenderPool:
   if err:=ValidateIndependentLeafACL(acl,s,ServerProducer,ACLSenderStage);err!=nil{return nil,err}
  }
  for _,prior:=range out{
   if prior.VolumeGUID!=guid{continue}
   if prior.Identity.FileIndex==w.FileIndex||boundedRootsOverlap(prior.Identity.FinalPath,w.FinalPath){
    return nil,errors.New("FI bounded native roots overlap or alias")
   }
   if prior.Spec.MinFreeBytes!=o.Spec.MinFreeBytes{return nil,errors.New("FI physical volume has conflicting free-space reserves")}
  }
  out=append(out,BoundedRootWitness{Spec:o.Spec,Identity:w,VolumeGUID:guid})
 }
 return out,nil
}

// AdmitBoundedAccountingRoot is the client-side, single-root native
// readback. It verifies only the requested root, never peer custody leaves.
// The authority independently derives its grants from the complete inventory.
func AdmitBoundedAccountingRoot(spec BoundedRootSpec,s IndependentWriterSIDs,expectedGUID string)(BoundedRootWitness,error){
 var zero BoundedRootWitness
 if err:=s.validate();err!=nil{return zero,err}
 if s.Security==""||expectedGUID==""||spec.MaxBytes==0||spec.MinFreeBytes==0{return zero,ErrAccountingAccess}
 normalized,err:=normalizeWindowsDirectory(spec.Path)
 if err!=nil{return zero,err}
 if normalized!=spec.Path||spec.Drive!=normalized[:1]{return zero,ErrAccountingAccess}
 w,acl,guid,err:=openBoundedRoot(spec.Path)
 if err!=nil{return zero,err}
 if !strings.EqualFold(expectedGUID,guid){return zero,ErrAccountingAccess}
 switch spec.Role{
 case BoundedWorkingRoot:err=ValidateIndependentParentACL(acl,s,"",ACLAnchorParent)
 case BoundedSenderPool:err=ValidateIndependentLeafACL(acl,s,ServerProducer,ACLSenderStage)
 default:return zero,ErrAccountingAccess
 }
 if err!=nil{return zero,err}
 return BoundedRootWitness{Spec:spec,Identity:w,VolumeGUID:guid},nil
}
