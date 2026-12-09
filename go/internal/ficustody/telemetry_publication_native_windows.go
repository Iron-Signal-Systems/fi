// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import(
 "errors"
 "path/filepath"
 "strings"

 "golang.org/x/sys/windows"
)

const TelemetryPublicationDirectoryName="telemetry"

// Telemetry is not a sixth evidence producer. Its local publication
// namespace is inside the existing host-wide sender metadata allocation.
// No new volume, storage quota or producer accounting grant is created.
type TelemetryPublicationPaths struct{
 Root,Spool,Release,Work,State,Lock,ClaimRoot,Sealed string
}
func PlanTelemetryPublication(p BoundedPlacement)(BoundedRootSpec,TelemetryPublicationPaths,error){
 var zero BoundedRootSpec
 if err:=validateBoundedPlacement(p);err!=nil{return zero,TelemetryPublicationPaths{},err}
 for _,w:=range p.Working{
  if w.Path!=p.Anchor{continue}
  root:=filepath.Join(p.SenderState,TelemetryPublicationDirectoryName)
  return w,TelemetryPublicationPaths{Root:root,Spool:filepath.Join(root,"spool"),Release:filepath.Join(root,"release"),Work:filepath.Join(root,".fi-spool-collector-work"),State:filepath.Join(root,"state"),Lock:filepath.Join(root,"state","spool-publish-boundary.lock"),ClaimRoot:filepath.Join(root,"generation-raw"),Sealed:filepath.Join(root,"sealed")},nil
 }
 return zero,TelemetryPublicationPaths{},ErrAccountingAccess
}

func telemetryPublicationACL(s IndependentWriterSIDs,directory bool,leaf string)(CustodyACLWitness,error){
 if err:=s.validate();err!=nil{return CustodyACLWitness{},err}
 if s.GovernedObservation==""||s.Security==""{return CustodyACLWitness{},ErrAccountingAccess}
 w:=CustodyACLWitness{OwnerSID:localAdminSID,Protected:true}
 add:=func(sid string,mask uint32,flags uint8){w.Entries=append(w.Entries,CustodyACLEntry{Type:windows.ACCESS_ALLOWED_ACE_TYPE,SID:sid,Mask:mask,Flags:flags})}
 var flags uint8
 if directory{flags=producerInheritFlags}
 for _,sid:=range []string{localAdminSID,localSystemSID,s.USN}{add(sid,producerReadMask,flags)}
 if directory{
  // The installed directories cannot be deleted by the sender; its
  // mutable payload children inherit the usual restricted writer ACE.
  add(s.Sender,producerModifyMask &^ uint32(windows.DELETE),0)
  add(s.Sender,producerModifyMask,producerInheritFlags|windows.INHERIT_ONLY_ACE)
 }else{add(s.Sender,producerLockMask,0)}
 add(rotatingOwnerRightsSID,producerOwnerRightsMask,flags)
 // Original spool files retain their ACL on retirement by rename.
 // Grant DELETE only on descendants of the three payload namespaces.
 // No authority deletion permission on the installed leaves themselves.
 switch leaf{
 case "spool",".fi-spool-collector-work","release":
  // A write-through rename preserves the source file's DACL. Replay
  // artifacts begin in collector work, so that leaf needs the same
  // inherited file-only DELETE permission as the final spool.
  add(StorageAuthorityServiceSID,uint32(windows.DELETE),windows.OBJECT_INHERIT_ACE|windows.INHERIT_ONLY_ACE)
 case "generation-raw","sealed":
  add(StorageAuthorityServiceSID,uint32(windows.DELETE),producerInheritFlags|windows.INHERIT_ONLY_ACE)
 }
 return w,nil
}

// The installer creates the complete private route before native USN
// seed capture. It remains inactive until a dedicated peer contract is
// approved. The standard sender cannot discover it as an evidence lane.
func TelemetryPublicationInstallPlan(p BoundedPlacement,s IndependentWriterSIDs)([]BoundedInstallObject,error){
 root,paths,err:=PlanTelemetryPublication(p)
 if err!=nil{return nil,err}
 var out []BoundedInstallObject
 for _,path:=range []string{paths.Root,paths.State,paths.Work,paths.Spool,paths.Release,paths.ClaimRoot,paths.Sealed,paths.Lock}{
  directory:=path!=paths.Lock
  acl,err:=telemetryPublicationACL(s,directory,filepath.Base(path))
  if err!=nil{return nil,err}
  out=append(out,BoundedInstallObject{Root:root,Object:IndependentInstallObject{Path:path,Directory:directory,SDDL:spilloverSDDL(acl)}})
 }
 return out,nil
}

func InspectTelemetryPublication(p BoundedPlacement,s IndependentWriterSIDs,w BoundedRootWitness)(TelemetryPublicationPaths,[]IndependentObjectWitness,error){
 var zero TelemetryPublicationPaths
 root,paths,err:=PlanTelemetryPublication(p)
 if err!=nil||root!=w.Spec{return zero,nil,errors.Join(err,ErrAccountingAccess)}
 admitted,err:=AdmitBoundedAccountingRoot(root,s,w.VolumeGUID)
 if err!=nil||!sameBoundedIdentity(admitted.Identity,w.Identity){return zero,nil,errors.Join(err,ErrReclamationProof)}
 plan,err:=TelemetryPublicationInstallPlan(p,s)
 if err!=nil{return zero,nil,err}
 var out []IndependentObjectWitness
 seen:=map[uint64]bool{w.Identity.FileIndex:true}
 for _,item:=range plan{
  o:=item.Object
  got,acl,err:=inspectIndependentPath(root.Path,o.Path,o.Directory)
  if err!=nil{return zero,nil,err}
  want,err:=telemetryPublicationACL(s,o.Directory,filepath.Base(o.Path))
  if err!=nil{return zero,nil,err}
  if err:=exactRetirementACL(acl,want);err!=nil{return zero,nil,err}
  rel,err:=filepath.Rel(root.Path,o.Path)
  if err!=nil||!filepath.IsLocal(rel)||got.FileIndex==0||seen[got.FileIndex]||!nativePathMatch(got,w.Identity,strings.TrimRight(w.Identity.FinalPath,"\\")+"\\"+rel){return zero,nil,ErrReclamationProof}
  seen[got.FileIndex]=true
  out=append(out,got)
 }
 return paths,out,nil
}

func AdmitTelemetryPublication(p BoundedPlacement,s IndependentWriterSIDs,w BoundedRootWitness)(TelemetryPublicationPaths,error){
 if err:=VerifyIndependentWriterIdentity(s,"",true);err!=nil{return TelemetryPublicationPaths{},err}
 paths,_,err:=InspectTelemetryPublication(p,s,w)
 return paths,err
}
