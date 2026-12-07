// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
 "errors"
 "fmt"
 "path/filepath"
 "strings"
 "unsafe"

 "golang.org/x/sys/windows"
)

var independentGetVolumeInfo=windows.NewLazySystemDLL("kernel32.dll").NewProc("GetVolumeInformationByHandleW")

// IndependentObjectWitness records kernel-observed identity and the exact
// ACL digest of an installed namespace object, not a source exclusion grant.
type IndependentObjectWitness struct {
 FinalPath string
 VolumeSerial uint32
 FileIndex uint64
 ACLSHA256 string
}

func independentLeafPath(p ProducerLayout,role IndependentACLRole)(string,bool,error){
 switch role{
 case ACLProducerState:return p.State,true,nil
 case ACLProducerWork:return p.Work,true,nil
 case ACLProducerSpool:return p.Spool,true,nil
 case ACLProducerRelease:return p.Release,true,nil
 case ACLProducerCapture:
  if (p.ID==USNProducer||p.ID==SecurityProducer)&&p.Capture!=""{return p.Capture,true,nil}
 case ACLSenderFrozen:return p.FrozenRaw,true,nil
 case ACLSenderStage:return p.SenderStage,true,nil
 case ACLPublicationLock:return p.PublicationLock,false,nil
 }
 return "",false,fmt.Errorf("invalid independent custody leaf %s/%s",p.ID,role)
}

// openIndependentObject opens the actual object, not a followed reparse
// target. Omit FILE_SHARE_DELETE while inspecting an installed boundary so
// another process cannot replace/rename any opened path component mid-proof.
func openIndependentObject(path string,directory,readACL bool)(windows.Handle,IndependentObjectWitness,error){
 return openIndependentObjectWithInfo(path,directory,readACL,nil)
}

// Inventory consumes the same handle metadata used for native admission.
// No second system call is needed to obtain the admitted object's size.
func openIndependentObjectWithInfo(path string,directory,readACL bool,observed *windows.ByHandleFileInformation)(windows.Handle,IndependentObjectWitness,error){
 wide,err:=windows.UTF16PtrFromString(path)
 if err!=nil{return windows.InvalidHandle,IndependentObjectWitness{},err}
 access:=uint32(windows.FILE_READ_ATTRIBUTES)
 if readACL{access|=uint32(windows.READ_CONTROL)}
 h,err:=windows.CreateFile(wide,access,windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
  nil,windows.OPEN_EXISTING,windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,0)
 if err!=nil{return windows.InvalidHandle,IndependentObjectWitness{},fmt.Errorf("open native custody object %s (access=0x%08x): %w",path,access,err)}
 fail:=func(e error)(windows.Handle,IndependentObjectWitness,error){
  _=windows.CloseHandle(h)
  return windows.InvalidHandle,IndependentObjectWitness{},e
 }
 var info windows.ByHandleFileInformation
 if err:=windows.GetFileInformationByHandle(h,&info);err!=nil{return fail(fmt.Errorf("GetFileInformationByHandle %s: %w",path,err))}
 if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT!=0 ||
  (info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY!=0)!=directory ||
  (!directory&&info.NumberOfLinks!=1){
  return fail(fmt.Errorf("FI custody object is a reparse point, wrong type or hard-linked file: %s",path))
 }
 var fsName [32]uint16
 ok,_,callErr:=independentGetVolumeInfo.Call(uintptr(h),0,0,0,0,0,
  uintptr(unsafe.Pointer(&fsName[0])),uintptr(len(fsName)))
 if ok==0{return fail(fmt.Errorf("read FI custody filesystem: %w",callErr))}
 if !strings.EqualFold(windows.UTF16ToString(fsName[:]),"NTFS"){
  return fail(errors.New("FI independent custody requires NTFS"))
 }
 // VOLUME_NAME_GUID | FILE_NAME_NORMALIZED. Bound the native path buffer.
 buf:=make([]uint16,32768)
 n,err:=windows.GetFinalPathNameByHandle(h,&buf[0],uint32(len(buf)),1)
 if err!=nil{return fail(fmt.Errorf("GetFinalPathNameByHandle %s: %w",path,err))}
 if n==0||n>=uint32(len(buf)){return fail(errors.New("invalid FI native final path length"))}
 final:=windows.UTF16ToString(buf[:n])
 if !strings.HasPrefix(strings.ToLower(final),"\\\\?\\volume{")||
  !strings.Contains(final,"}\\"){
  return fail(errors.New("FI custody final path has no native volume GUID"))
 }
 if observed!=nil{*observed=info}
 return h,IndependentObjectWitness{
  FinalPath:final,VolumeSerial:info.VolumeSerialNumber,
  FileIndex:uint64(info.FileIndexHigh)<<32|uint64(info.FileIndexLow),
 },nil
}

// inspectIndependentPath binds ACL readback to the exact native handle.
// Every intermediate path under the configured root is separately opened;
// aliases cannot substitute a peer's state or spool. The root identity
// must later be bound to the durable native source seed before activation.
func inspectIndependentPath(root,path string,directory bool)(IndependentObjectWitness,CustodyACLWitness,error){
 if _,err:=normalizeWindowsDirectory(root);err!=nil{return IndependentObjectWitness{},CustodyACLWitness{},err}
 rel,err:=filepath.Rel(root,path)
 if err!=nil||rel=="."||rel==".."||strings.HasPrefix(rel,"..\\")||filepath.IsAbs(rel){
  return IndependentObjectWitness{},CustodyACLWitness{},errors.New("FI custody leaf escaped exact root")
 }
 h,anchor,err:=openIndependentObject(root,true,false)
 if err!=nil{return IndependentObjectWitness{},CustodyACLWitness{},err}
 handles:=[]windows.Handle{h}
 defer func(){for i:=len(handles)-1;i>=0;i--{_ =windows.CloseHandle(handles[i])}}()
 parentPath:=root
 expectedFinal:=anchor.FinalPath
 parts:=strings.Split(rel,"\\")
 for i,part:=range parts{
  if part==""||part=="."||part==".."{return IndependentObjectWitness{},CustodyACLWitness{},errors.New("ambiguous FI custody component")}
  parentPath=filepath.Join(parentPath,part)
  expectedFinal=strings.TrimRight(expectedFinal,"\\")+"\\"+part
  last:=i==len(parts)-1
  child,w,err:=openIndependentObject(parentPath,!last||directory,last)
  if err!=nil{return IndependentObjectWitness{},CustodyACLWitness{},err}
  handles=append(handles,child)
  if w.VolumeSerial!=anchor.VolumeSerial||!strings.EqualFold(w.FinalPath,expectedFinal){
   return IndependentObjectWitness{},CustodyACLWitness{},fmt.Errorf("FI custody native path mismatch at %q",parentPath)
  }
  if !last{continue}
  sd,err:=windows.GetSecurityInfo(child,windows.SE_FILE_OBJECT,
   windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
  if err!=nil{return IndependentObjectWitness{},CustodyACLWitness{},fmt.Errorf("read native custody DACL %s: %w",parentPath,err)}
  acl,digest,err:=decodeCustodyACLWitness(sd)
  if err!=nil{return IndependentObjectWitness{},CustodyACLWitness{},err}
  w.ACLSHA256=digest
  return w,acl,nil
 }
 return IndependentObjectWitness{},CustodyACLWitness{},errors.New("missing FI custody leaf")
}

// InspectIndependentLeaf verifies the exact initial installer leaf policy
// against a native file/directory handle. It cannot authorize rotated spool
// replacement, rebase a source cursor or turn an unverified layout live.
func InspectIndependentLeaf(l IndependentLayout,s IndependentWriterSIDs,id ProducerID,role IndependentACLRole)(IndependentObjectWitness,error){
 if err:=s.validateForLayout(l);err!=nil{return IndependentObjectWitness{},err}
 p,err:=l.Producer(id)
 if err!=nil{return IndependentObjectWitness{},err}
 path,dir,err:=independentLeafPath(p,role)
 if err!=nil{return IndependentObjectWitness{},err}
 w,acl,err:=inspectIndependentPath(l.Root(),path,dir)
 if err!=nil{return IndependentObjectWitness{},err}
 if err:=ValidateIndependentLeafACL(acl,s,id,role);err!=nil{return IndependentObjectWitness{},err}
 return w,nil
}
