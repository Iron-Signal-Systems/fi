// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
 "context"
 "errors"
 "fmt"
 "strconv"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
 "golang.org/x/sys/windows"
)

// ConfiguredNativeRootWitness binds a configuration-selected root to
// a native identity. Install/data and retained roots do not authorize
// writes to be omitted. Only the exact separately protected writer
// boundary may be scanned as an additional active custody tree.
type ConfiguredNativeRootWitness struct {
 Root records.USNAdditionalExclusionRoot
 Path string
 Native IndependentObjectWitness
}

// Exact first-release protected writer ACL. Unlike normal program/data
// administration ACLs this permits only one specific FI service writer,
// no ACL-administration rights, and two read-only administrative ACEs.
func validateConfiguredWriterACL(actual CustodyACLWitness,writerSID string)error{
 sid,err:=windows.StringToSid(writerSID)
 if err!=nil||sid==nil||sid.String()!=writerSID||writerSID==localAdminSID||writerSID==localSystemSID{return ErrAccountingAccess}
 if !actual.Protected||actual.OwnerSID!=localAdminSID||len(actual.Entries)!=3{return ErrAccountingAccess}
 want:=map[string]uint32{localAdminSID:0x001200A9,localSystemSID:0x001200A9,writerSID:0x001301BF}
 for _,ace:=range actual.Entries{
  mask,ok:=want[ace.SID]
  if !ok||ace.Type!=windows.ACCESS_ALLOWED_ACE_TYPE||ace.Flags!=uint8(windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE)||ace.Mask!=mask{return ErrAccountingAccess}
  delete(want,ace.SID)
 }
 if len(want)!=0{return ErrAccountingAccess}
 return nil
}

// ReadConfiguredNativeRoot performs exact native path, volume and
// sequence identity readback. No recursion or permission changes.
// A writer SID is mandatory only for a separately protected active root;
// supplying one for an observation-only root cannot grant omission.
func ReadConfiguredNativeRoot(path,role,writerSID string,volume records.VolumeIdentity)(ConfiguredNativeRootWitness,error){
 var zero ConfiguredNativeRootWitness
 if err:=records.ValidateVolumeIdentity(volume);err!=nil{return zero,err}
 active:=role==records.USNRootConfiguredStorage
 switch role{
 case records.USNRootConfiguredStorage:
  if writerSID==""{return zero,ErrAccountingAccess}
 case records.USNRootInstall,records.USNRootData,records.USNRootRetained:
  if writerSID!=""{return zero,ErrAccountingAccess}
 default:return zero,ErrAccountingAccess
 }
 w,acl,guid,err:=openBoundedRootWithACL(path,active)
 if err!=nil{return zero,err}
 if !strings.EqualFold(guid,volume.VolumeGUID)||w.FileIndex==0{return zero,ErrAccountingAccess}
 serial,err:=strconv.ParseUint(volume.VolumeSerial,10,64)
 if err!=nil||uint32(serial)!=w.VolumeSerial{return zero,ErrAccountingAccess}
 if active{if err:=validateConfiguredWriterACL(acl,writerSID);err!=nil{return zero,fmt.Errorf("FI configured writer boundary %q: %w",path,err)}}
 id:=records.NTFSObjectIdentity{MethodVersion:volume.MethodVersion,FileReferenceNumber:strconv.FormatUint(w.FileIndex&((1<<48)-1),10),SequenceNumber:strconv.FormatUint(w.FileIndex>>48,10)}
 if err:=records.ValidateNTFSObjectIdentity(id);err!=nil{return zero,err}
 return ConfiguredNativeRootWitness{Root:records.USNAdditionalExclusionRoot{Role:role,Identity:id},Path:path,Native:w},nil
}

// ScanConfiguredWriterRoot is an installation-only bounded scan. The
// native root identity and exact ACL must be unchanged before and after.
// The caller must separately establish that all writers are stopped and
// that the tree's installed descendant ACLs satisfy the writer boundary.
func ScanConfiguredWriterRoot(ctx context.Context,path,writerSID string,volume records.VolumeIdentity,maxDirectories int)(ConfiguredNativeRootWitness,Inspection,error){
 var zero ConfiguredNativeRootWitness
 var empty Inspection
 before,err:=ReadConfiguredNativeRoot(path,records.USNRootConfiguredStorage,writerSID,volume)
 if err!=nil{return zero,empty,err}
 scan,err:=InspectNativeCustodyDirectories(ctx,path,maxDirectories)
 if err!=nil{return zero,empty,err}
 if scan.Snapshot.Volume!=volume||scan.Snapshot.Root!=before.Root.Identity{return zero,empty,ErrAccountingAccess}
 after,err:=ReadConfiguredNativeRoot(path,records.USNRootConfiguredStorage,writerSID,volume)
 if err!=nil||after!=before{return zero,empty,errors.Join(err,ErrAccountingAccess)}
 return before,scan,nil
}
