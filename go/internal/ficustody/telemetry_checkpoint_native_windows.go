// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import(
 "context"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "strings"
 "unsafe"

 "golang.org/x/sys/windows"
)

func validTelemetryCheckpointStage(name string)bool{
 switch name{
 case "telemetry-ficollector.state.stage","telemetry-figovernedrootcollector.state.stage","telemetry-figovernedobservationengine.state.stage","telemetry-fiusnengine.state.stage","telemetry-fisecurityengine.state.stage","telemetry-fistorageauthority.state.stage","telemetry-fisender.state.stage":return true
 }
 return false
}

// Explicit file ACL, not an inherited authority delete grant on the
// sender's entire private state directory. The committed replacement
// retains the same narrow ACL; recovery accepts only fixed stage names.
func telemetryCheckpointACL(s IndependentWriterSIDs)(CustodyACLWitness,error){
 if err:=s.validate();err!=nil{return CustodyACLWitness{},err}
 w:=CustodyACLWitness{OwnerSID:s.Sender,Protected:true}
 for _,v:=range []struct{sid string;mask uint32}{
  {localAdminSID,producerReadMask},{localSystemSID,producerReadMask},
  {s.USN,producerReadMask},{s.Sender,producerModifyMask},
  {rotatingOwnerRightsSID,producerOwnerRightsMask},{StorageAuthorityServiceSID,0x00010000},
 }{w.Entries=append(w.Entries,CustodyACLEntry{Type:windows.ACCESS_ALLOWED_ACE_TYPE,SID:v.sid,Mask:v.mask})}
 return w,nil
}

func CreateSenderTelemetryStage(s IndependentWriterSIDs,path string)(*os.File,error){
 if !filepath.IsAbs(path)||!validTelemetryCheckpointStage(filepath.Base(path)){return nil,ErrAccountingAccess}
 if err:=VerifyIndependentWriterIdentity(s,"",true);err!=nil{return nil,err}
 acl,err:=telemetryCheckpointACL(s);if err!=nil{return nil,err}
 var sd strings.Builder
 sd.WriteString("O:"+acl.OwnerSID+"D:P")
 for _,ace:=range acl.Entries{fmt.Fprintf(&sd,"(A;;0x%08X;;;%s)",ace.Mask,ace.SID)}
 descriptor,err:=windows.SecurityDescriptorFromString(sd.String());if err!=nil{return nil,err}
 attrs:=windows.SecurityAttributes{Length:uint32(unsafe.Sizeof(windows.SecurityAttributes{})),SecurityDescriptor:descriptor}
 wide,err:=windows.UTF16PtrFromString(path);if err!=nil{return nil,err}
 h,err:=windows.CreateFile(wide,windows.GENERIC_WRITE,0,&attrs,windows.CREATE_NEW,windows.FILE_ATTRIBUTE_NORMAL,0)
 if err!=nil{return nil,err}
 f:=os.NewFile(uintptr(h),path)
 if f==nil{windows.CloseHandle(h);return nil,ErrAccountingAccess}
 return f,nil
}

// Caller holds the exact sender metadata ancestry pinned and has
// independently verified the committed checkpoint. A stage has never
// authorized publication. Only this fixed, single-link file may be
// discarded; return its measured length for startup-ledger credit.
func DiscardSenderTelemetryStage(ctx context.Context,s IndependentWriterSIDs,dir string,anchor IndependentObjectWitness,name string,maxBytes uint64)(uint64,error){
 if ctx==nil||!validTelemetryCheckpointStage(name)||!filepath.IsAbs(dir)||maxBytes==0{return 0,ErrAccountingAccess}
 if err:=ctx.Err();err!=nil{return 0,err}
 path:=filepath.Join(dir,name)
 wide,err:=windows.UTF16PtrFromString(path);if err!=nil{return 0,err}
 h,err:=windows.CreateFile(wide,windows.GENERIC_READ|windows.DELETE|windows.READ_CONTROL,windows.FILE_SHARE_READ,nil,windows.OPEN_EXISTING,windows.FILE_FLAG_OPEN_REPARSE_POINT,0)
 if errors.Is(err,windows.ERROR_FILE_NOT_FOUND){return 0,nil}
 if err!=nil{return 0,err}
 defer func(){if h!=windows.InvalidHandle{_ =windows.CloseHandle(h)}}()
 var info windows.ByHandleFileInformation
 if err:=windows.GetFileInformationByHandle(h,&info);err!=nil{return 0,err}
 size:=uint64(info.FileSizeHigh)<<32|uint64(info.FileSizeLow)
 if size>maxBytes||info.NumberOfLinks!=1||info.VolumeSerialNumber!=anchor.VolumeSerial||info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT)!=0{return 0,ErrReclamationProof}
 buf:=make([]uint16,32768)
 n,err:=windows.GetFinalPathNameByHandle(h,&buf[0],uint32(len(buf)),1)
 if err!=nil||n==0||n>=uint32(len(buf))||!strings.EqualFold(windows.UTF16ToString(buf[:n]),strings.TrimRight(anchor.FinalPath,"\\")+"\\"+name){return 0,errors.Join(err,ErrReclamationProof)}
 sd,err:=windows.GetSecurityInfo(h,windows.SE_FILE_OBJECT,windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
 if err!=nil{return 0,err}
 got,_,err:=decodeCustodyACLWitness(sd);if err!=nil{return 0,err}
 want,err:=telemetryCheckpointACL(s);if err!=nil{return 0,err}
 if err:=exactRetirementACL(got,want);err!=nil{return 0,err}
 disposition:=byte(1)
 if err:=windows.SetFileInformationByHandle(h,4,&disposition,1);err!=nil{return 0,err}
 if err:=windows.CloseHandle(h);err!=nil{return 0,err}
 h=windows.InvalidHandle
 if _,err:=os.Lstat(path);!errors.Is(err,os.ErrNotExist){return 0,errors.Join(err,ErrReclamationProof)}
 return size,nil
}
