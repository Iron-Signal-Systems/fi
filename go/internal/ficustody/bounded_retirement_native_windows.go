// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import(
 "context"
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strconv"
 "strings"

 "golang.org/x/sys/windows"
)

const BoundedRetirementDirectoryName="retirement"
const ACLBoundedRetirementState IndependentACLRole="bounded-retirement-state"

// No producer or sender may publish a retirement floor. The USN engine
// and governed reader can read this state, but cannot delete/replace it.
func BoundedRetirementStateACL(s IndependentWriterSIDs)(CustodyACLWitness,error){
 if err:=s.validate();err!=nil{return CustodyACLWitness{},err}
 if s.Security==""{return CustodyACLWitness{},ErrAccountingAccess}
 w:=CustodyACLWitness{OwnerSID:localAdminSID,Protected:true}
 for _,v:=range []struct{sid string;mask uint32}{
  {localAdminSID,producerReadMask},{localSystemSID,producerReadMask},
  {s.USN,producerReadMask},{s.Governed,producerReadMask},{s.Security,producerReadMask},{s.Server,producerReadMask},
  {rotatingOwnerRightsSID,producerOwnerRightsMask},{StorageAuthorityServiceSID,producerModifyMask},
 }{w.Entries=append(w.Entries,CustodyACLEntry{Type:windows.ACCESS_ALLOWED_ACE_TYPE,Flags:producerInheritFlags,Mask:v.mask,SID:v.sid})}
 if s.GovernedObservation!=""{w.Entries=append(w.Entries,CustodyACLEntry{Type:windows.ACCESS_ALLOWED_ACE_TYPE,Flags:producerInheritFlags,Mask:producerReadMask,SID:s.GovernedObservation})}
 return w,nil
}
func BoundedRetirementStateSDDL(s IndependentWriterSIDs)(string,error){
 w,err:=BoundedRetirementStateACL(s)
 if err!=nil{return "",err}
 var b strings.Builder
 b.WriteString("O:BAD:P")
 for _,a:=range w.Entries{fmt.Fprintf(&b,"(A;OICI;0x%08X;;;%s)",a.Mask,a.SID)}
 return b.String(),nil
}
func exactRetirementACL(actual,want CustodyACLWitness)error{
 if !actual.Protected||actual.OwnerSID!=want.OwnerSID||len(actual.Entries)!=len(want.Entries){return ErrAccountingAccess}
 set:=map[CustodyACLEntry]bool{}
 for _,a:=range want.Entries{set[a]=true}
 for _,a:=range actual.Entries{if !set[a]{return ErrAccountingAccess};delete(set,a)}
 if len(set)!=0{return ErrAccountingAccess}
 return nil
}
func ValidateBoundedRetirementStateACL(actual CustodyACLWitness,s IndependentWriterSIDs)error{
 want,err:=BoundedRetirementStateACL(s)
 if err!=nil{return err}
 return exactRetirementACL(actual,want)
}

// Authority may delete direct child files in the exact native USN queue.
// It receives no write permission on raw evidence or checkpoint files,
// and no delete right on the queue itself or other producers' trees.
func BoundedUSNQueueACL(s IndependentWriterSIDs)(CustodyACLWitness,error){
 w,err:=IndependentLeafACL(s,USNProducer,ACLProducerCapture)
 if err!=nil{return w,err}
 if s.Security==""{return CustodyACLWitness{},ErrAccountingAccess}
 w.Entries=append(w.Entries,CustodyACLEntry{Type:windows.ACCESS_ALLOWED_ACE_TYPE,Mask:0x00000040,SID:StorageAuthorityServiceSID})
 return w,nil
}
func BoundedUSNQueueSDDL(s IndependentWriterSIDs)(string,error){
 if _,err:=BoundedUSNQueueACL(s);err!=nil{return "",err}
 base,err:=IndependentLeafSDDL(s,USNProducer,ACLProducerCapture)
 if err!=nil{return "",err}
 return base+fmt.Sprintf("(A;;0x00000040;;;%s)",StorageAuthorityServiceSID),nil
}
func validRetirementScope(scope string)bool{
 if len(scope)!=39||!strings.HasPrefix(scope,"volume-"){return false}
 raw,err:=hex.DecodeString(scope[7:])
 return err==nil&&len(raw)==16&&scope==strings.ToLower(scope)
}
func validUSNRetirementName(name string)bool{
 n:=strings.TrimPrefix(name,"directory-history-")
 if len(n)!=len("batch-00000000000000000000.json")||!strings.HasPrefix(n,"batch-")||!strings.HasSuffix(n,".json"){return false}
 digits:=n[6:len(n)-5]
 v,err:=strconv.ParseUint(digits,10,64)
 return err==nil&&fmt.Sprintf("%020d",v)==digits
}
func InspectBoundedRetirementState(w BoundedRootWitness,s IndependentWriterSIDs)(IndependentObjectWitness,error){
 if w.Spec.Role!=BoundedWorkingRoot{return IndependentObjectWitness{},ErrAccountingAccess}
 root,err:=AdmitBoundedAccountingRoot(w.Spec,s,w.VolumeGUID)
 if err!=nil||!sameBoundedIdentity(root.Identity,w.Identity){return IndependentObjectWitness{},errors.Join(err,ErrReclamationProof)}
 state,acl,err:=inspectIndependentPath(w.Spec.Path,filepath.Join(w.Spec.Path,BoundedRetirementDirectoryName),true)
 if err!=nil{return state,err}
 if err:=ValidateBoundedRetirementStateACL(acl,s);err!=nil{return state,err}
 if !nativePathMatch(state,w.Identity,strings.TrimRight(w.Identity.FinalPath,"\\")+"\\"+BoundedRetirementDirectoryName){return state,ErrReclamationProof}
 return state,nil
}

// withPinnedUSNQueue holds every custody ancestor open without share-delete.
// The operation must still be called only by the authority after validating
// the committed retirement record and its exact immutable file membership.
func withPinnedUSNQueue(w BoundedRootWitness,s IndependentWriterSIDs,scope string,fn func(string,IndependentObjectWitness)error)error{
 if !validRetirementScope(scope)||fn==nil||w.Spec.Role!=BoundedWorkingRoot{return ErrAccountingAccess}
 root,err:=AdmitBoundedAccountingRoot(w.Spec,s,w.VolumeGUID)
 if err!=nil||!sameBoundedIdentity(root.Identity,w.Identity){return errors.Join(err,ErrReclamationProof)}
 l,err:=NewFourProducerWindowsLayout(w.Spec.Path)
 if s.GovernedObservation!=""{l,err=NewFiveProducerWindowsLayout(w.Spec.Path)}
 if err!=nil{return err}
 p,err:=l.Producer(USNProducer)
 if err!=nil{return err}
 queue:=filepath.Join(p.Capture,scope)
 actual,acl,err:=inspectIndependentPath(w.Spec.Path,queue,true)
 if err!=nil{return err}
 want,err:=BoundedUSNQueueACL(s)
 if err!=nil{return err}
 if err:=exactRetirementACL(acl,want);err!=nil{return err}
 rel,err:=filepath.Rel(w.Spec.Path,queue)
 if err!=nil||!filepath.IsLocal(rel){return ErrReclamationProof}
 paths:=[]string{w.Spec.Path}
 for _,part:=range strings.Split(rel,"\\"){paths=append(paths,filepath.Join(paths[len(paths)-1],part))}
 var handles []windows.Handle
 defer func(){for i:=len(handles)-1;i>=0;i--{_ =windows.CloseHandle(handles[i])}}()
 expected:=w.Identity.FinalPath
 for i,path:=range paths{
  h,got,err:=openIndependentObject(path,true,false)
  if err!=nil{return err}
  handles=append(handles,h)
  if i>0{expected=strings.TrimRight(expected,"\\")+"\\"+filepath.Base(path)}
  if !nativePathMatch(got,w.Identity,expected){return ErrReclamationProof}
  if i==0&&got.FileIndex!=w.Identity.FileIndex{return ErrReclamationProof}
  if i==len(paths)-1&&got.FileIndex!=actual.FileIndex{return ErrReclamationProof}
 }
 return fn(queue,actual)
}

// Measure exact logical length and SHA-256 of a single file by native
// handle. Pin the file against write/delete while reading; reject links,
// reparse points, alternate paths and native volume drift.
func boundedUSNFile(ctx context.Context,queue string,anchor IndependentObjectWitness,name,sha string,size uint64,remove bool,expected ReclamationFootprint)(ReclamationFootprint,error){
 return boundedRetirementFile(ctx,queue,anchor,name,sha,size,remove,expected,nil)
}

func boundedRetirementFile(ctx context.Context,queue string,anchor IndependentObjectWitness,name,sha string,size uint64,remove bool,expected ReclamationFootprint,measuredSHA *string)(ReclamationFootprint,error){
 return boundedRetirementFileWithIndex(ctx,queue,anchor,name,sha,size,remove,expected,measuredSHA,0,false)
}
func boundedRetirementFileWithIndex(ctx context.Context,queue string,anchor IndependentObjectWitness,name,sha string,size uint64,remove bool,expected ReclamationFootprint,measuredSHA *string,index uint64,archive bool)(ReclamationFootprint,error){
 var zero ReclamationFootprint
 valid:=validBoundedRetirementFileName(name)
 max:=uint64(128<<20)
 if archive{valid=validProtectedArchiveFileName(name);max=512<<20}
 if ctx==nil||!valid||size==0||size>=1<<63||(name!="tasks.jsonl"&&size>max)||(len(sha)!=64&&!(sha==""&&measuredSHA!=nil&&!remove&&validBaselineSegmentName(name))){return zero,ErrReclamationProof}
 if sha!=""{if _,err:=hex.DecodeString(sha);err!=nil{return zero,ErrReclamationProof}}
 if err:=ctx.Err();err!=nil{return zero,err}
 path:=filepath.Join(queue,name)
 wide,err:=windows.UTF16PtrFromString(path)
 if err!=nil{return zero,err}
 access:=uint32(windows.GENERIC_READ)
 if remove{access|=windows.DELETE}
 h,err:=windows.CreateFile(wide,access,windows.FILE_SHARE_READ,nil,windows.OPEN_EXISTING,windows.FILE_FLAG_OPEN_REPARSE_POINT,0)
 if errors.Is(err,windows.ERROR_FILE_NOT_FOUND){return zero,nil}
 if err!=nil{return zero,err}
 f:=os.NewFile(uintptr(h),path)
 if f==nil{_ =windows.CloseHandle(h);return zero,ErrReclamationProof}
 defer f.Close()
 var info windows.ByHandleFileInformation
 if err:=windows.GetFileInformationByHandle(h,&info);err!=nil{return zero,err}
 gotSize:=uint64(info.FileSizeHigh)<<32|uint64(info.FileSizeLow)
 if info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT)!=0||info.NumberOfLinks!=1||info.VolumeSerialNumber!=anchor.VolumeSerial||gotSize!=size||(index!=0&&index!=(uint64(info.FileIndexHigh)<<32|uint64(info.FileIndexLow))){return zero,ErrReclamationProof}
 buf:=make([]uint16,32768)
 n,err:=windows.GetFinalPathNameByHandle(h,&buf[0],uint32(len(buf)),1)
 if err!=nil||n==0||n>=uint32(len(buf)){return zero,errors.Join(err,ErrReclamationProof)}
 final:=windows.UTF16ToString(buf[:n])
 if !strings.EqualFold(final,strings.TrimRight(anchor.FinalPath,"\\")+"\\"+name){return zero,ErrReclamationProof}
 hash:=sha256.New()
 count,err:=io.Copy(hash,io.LimitReader(f,int64(size)+1))
 actualSHA:=hex.EncodeToString(hash.Sum(nil))
 if err!=nil||uint64(count)!=size||(sha!=""&&actualSHA!=sha){return zero,errors.Join(err,ErrReclamationProof)}
 sha=actualSHA
 var after windows.ByHandleFileInformation
 if err:=windows.GetFileInformationByHandle(h,&after);err!=nil||after.FileIndexHigh!=info.FileIndexHigh||after.FileIndexLow!=info.FileIndexLow||after.FileSizeHigh!=info.FileSizeHigh||after.FileSizeLow!=info.FileSizeLow||after.VolumeSerialNumber!=info.VolumeSerialNumber||after.NumberOfLinks!=info.NumberOfLinks||after.FileAttributes!=info.FileAttributes||after.LastWriteTime!=info.LastWriteTime{return zero,errors.Join(err,ErrReclamationProof)}
 id:=sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%d:%d:%s",strings.ToLower(final),info.FileIndexHigh,info.FileIndexLow,size,sha)))
 result:=ReclamationFootprint{Identity:hex.EncodeToString(id[:]),Bytes:size}
 if !remove{if measuredSHA!=nil{*measuredSHA=sha};return result,nil}
 if result!=expected{return zero,ErrReclamationProof}
 if err:=ctx.Err();err!=nil{return zero,err}
 // FileDispositionInfo=4; FILE_DISPOSITION_INFO is one BOOLEAN.
 // Delete the verified handle, not a fresh path lookup.
 disposition:=byte(1)
 if err:=windows.SetFileInformationByHandle(h,4,&disposition,1);err!=nil{return zero,err}
 if err:=f.Close();err!=nil{return zero,err}
 if _,err:=os.Lstat(path);!errors.Is(err,os.ErrNotExist){return zero,errors.Join(err,ErrReclamationProof)}
 return result,nil
}
func MeasureBoundedUSNRetirementFile(ctx context.Context,w BoundedRootWitness,s IndependentWriterSIDs,scope,name,sha string,size uint64)(ReclamationFootprint,error){
 if !validUSNRetirementName(name){return ReclamationFootprint{},ErrReclamationProof}
 var result ReclamationFootprint
 err:=withPinnedUSNQueue(w,s,scope,func(queue string,a IndependentObjectWitness)error{
  var err error
  result,err=boundedUSNFile(ctx,queue,a,name,sha,size,false,ReclamationFootprint{})
  return err
 })
 return result,err
}
func DeleteBoundedUSNRetirementFile(ctx context.Context,w BoundedRootWitness,s IndependentWriterSIDs,scope,name,sha string,size uint64,expected ReclamationFootprint)error{
 if !validUSNRetirementName(name)||expected.Identity==""||expected.Bytes!=size{return ErrReclamationProof}
 return withPinnedUSNQueue(w,s,scope,func(queue string,a IndependentObjectWitness)error{
  got,err:=boundedUSNFile(ctx,queue,a,name,sha,size,true,expected)
  if err==nil&&got!=expected{return ErrReclamationProof}
  return err
 })
}


// WithPinnedBoundedRetirementState verifies and pins the native authority
// namespace for one serialized read/replace/cleanup transaction.
func WithPinnedBoundedRetirementState(w BoundedRootWitness,s IndependentWriterSIDs,fn func(string)error)error{
 if fn==nil{return ErrAccountingAccess}
 state,err:=InspectBoundedRetirementState(w,s)
 if err!=nil{return err}
 h,root,err:=openIndependentObject(w.Spec.Path,true,false)
 if err!=nil{return err}
 defer windows.CloseHandle(h)
 if !nativePathMatch(root,w.Identity,w.Identity.FinalPath)||root.FileIndex!=w.Identity.FileIndex{return ErrReclamationProof}
 path:=filepath.Join(w.Spec.Path,BoundedRetirementDirectoryName)
 sh,got,err:=openIndependentObject(path,true,false)
 if err!=nil{return err}
 defer windows.CloseHandle(sh)
 if !nativePathMatch(got,w.Identity,state.FinalPath)||got.FileIndex!=state.FileIndex{return ErrReclamationProof}
 after,err:=InspectBoundedRetirementState(w,s)
 if err!=nil||!sameBoundedIdentity(state,after){return errors.Join(err,ErrReclamationProof)}
 return fn(path)
}


func validSecurityWorkingName(name string)bool{
 n:=strings.TrimSuffix(name,".gz")
 if len(n)!=len("segment-00000000000000000000.json")||!strings.HasPrefix(n,"segment-")||!strings.HasSuffix(n,".json"){return false}
 digits:=n[8:len(n)-5]
 v,err:=strconv.ParseUint(digits,10,64)
 return err==nil&&v>0&&fmt.Sprintf("%020d",v)==digits
}
func withPinnedSecurityCapture(w BoundedRootWitness,s IndependentWriterSIDs,fn func(string,IndependentObjectWitness)error)error{
 root,err:=AdmitBoundedAccountingRoot(w.Spec,s,w.VolumeGUID)
 if err!=nil||!sameBoundedIdentity(root.Identity,w.Identity)||w.Spec.Role!=BoundedWorkingRoot{return errors.Join(err,ErrReclamationProof)}
 l,err:=NewFourProducerWindowsLayout(w.Spec.Path)
 if s.GovernedObservation!=""{l,err=NewFiveProducerWindowsLayout(w.Spec.Path)}
 if err!=nil{return err}
 p,err:=l.Producer(SecurityProducer)
 if err!=nil{return err}
 actual,err:=InspectBoundedLeaf(l,s,SecurityProducer,ACLProducerCapture)
 if err!=nil{return err}
 rel,err:=filepath.Rel(w.Spec.Path,p.Capture)
 if err!=nil||!filepath.IsLocal(rel){return ErrReclamationProof}
 paths:=[]string{w.Spec.Path}
 for _,part:=range strings.Split(rel,"\\"){paths=append(paths,filepath.Join(paths[len(paths)-1],part))}
 var handles []windows.Handle
 defer func(){for i:=len(handles)-1;i>=0;i--{_ =windows.CloseHandle(handles[i])}}()
 expected:=w.Identity.FinalPath
 for i,path:=range paths{
  h,got,err:=openIndependentObject(path,true,false)
  if err!=nil{return err}
  handles=append(handles,h)
  if i>0{expected=strings.TrimRight(expected,"\\")+"\\"+filepath.Base(path)}
  if !nativePathMatch(got,w.Identity,expected)||i==0&&got.FileIndex!=w.Identity.FileIndex||i==len(paths)-1&&got.FileIndex!=actual.FileIndex{return ErrReclamationProof}
 }
 return fn(p.Capture,actual)
}
func MeasureBoundedSecurityWorkingFile(ctx context.Context,w BoundedRootWitness,s IndependentWriterSIDs,name,sha string,size uint64)(ReclamationFootprint,error){
 var result ReclamationFootprint
 if !validSecurityWorkingName(name){return result,ErrReclamationProof}
 err:=withPinnedSecurityCapture(w,s,func(queue string,a IndependentObjectWitness)error{
  var err error
  result,err=boundedUSNFile(ctx,queue,a,name,sha,size,false,ReclamationFootprint{})
  return err
 })
 return result,err
}
func DeleteBoundedSecurityWorkingFile(ctx context.Context,w BoundedRootWitness,s IndependentWriterSIDs,name,sha string,size uint64,expected ReclamationFootprint)error{
 if !validSecurityWorkingName(name)||expected.Identity==""||expected.Bytes!=size{return ErrReclamationProof}
 return withPinnedSecurityCapture(w,s,func(queue string,a IndependentObjectWitness)error{
  got,err:=boundedUSNFile(ctx,queue,a,name,sha,size,true,expected)
  if err==nil&&got!=expected{return ErrReclamationProof}
  return err
 })
}


// Baseline reclamation is restricted to exact task files in
// an exact admitted producer/scope/run. All ancestors are pinned.
func withPinnedBaselineRun(w BoundedRootWitness,s IndependentWriterSIDs,id ProducerID,scope,run string,fn func(string,IndependentObjectWitness)error)error{
 if (id!=ServerProducer&&id!=GovernedProducer)||!validReclamationObjectID(scope)||!validReclamationObjectID(run)||fn==nil{return ErrAccountingAccess}
 root,err:=AdmitBoundedAccountingRoot(w.Spec,s,w.VolumeGUID)
 if err!=nil||!sameBoundedIdentity(root.Identity,w.Identity)||w.Spec.Role!=BoundedWorkingRoot{return errors.Join(err,ErrReclamationProof)}
 l,err:=NewFourProducerWindowsLayout(w.Spec.Path)
 if s.GovernedObservation!=""{l,err=NewFiveProducerWindowsLayout(w.Spec.Path)}
 if err!=nil{return err}
 p,err:=l.Producer(id)
 if err!=nil{return err}
 state,err:=InspectBoundedLeaf(l,s,id,ACLProducerState)
 if err!=nil{return err}
 family:="server-baselines"
 if id==GovernedProducer{family="root-evaluations"}
 dir:=filepath.Join(p.State,family,scope,"runs",run)
 rel,err:=filepath.Rel(w.Spec.Path,dir)
 if err!=nil||!filepath.IsLocal(rel){return ErrReclamationProof}
 paths:=[]string{w.Spec.Path}
 for _,part:=range strings.Split(rel,"\\"){paths=append(paths,filepath.Join(paths[len(paths)-1],part))}
 var handles []windows.Handle
 defer func(){for i:=len(handles)-1;i>=0;i--{_ =windows.CloseHandle(handles[i])}}()
 expected:=w.Identity.FinalPath
 var actual IndependentObjectWitness
 for i,path:=range paths{
  h,got,err:=openIndependentObject(path,true,false)
  if err!=nil{return err}
  handles=append(handles,h)
  if i>0{expected=strings.TrimRight(expected,"\\")+"\\"+filepath.Base(path)}
  if !nativePathMatch(got,w.Identity,expected)||i==0&&got.FileIndex!=w.Identity.FileIndex||strings.EqualFold(path,p.State)&&got.FileIndex!=state.FileIndex{return ErrReclamationProof}
  actual=got
 }
 return fn(dir,actual)
}

func MeasureBoundedBaselineTasks(ctx context.Context,w BoundedRootWitness,s IndependentWriterSIDs,id ProducerID,scope,run,sha string,size uint64)(ReclamationFootprint,error){
 var result ReclamationFootprint
 err:=withPinnedBaselineRun(w,s,id,scope,run,func(dir string,a IndependentObjectWitness)error{
  var err error
  result,err=boundedUSNFile(ctx,dir,a,"tasks.jsonl",sha,size,false,ReclamationFootprint{})
  return err
 })
 return result,err
}
func DeleteBoundedBaselineTasks(ctx context.Context,w BoundedRootWitness,s IndependentWriterSIDs,id ProducerID,scope,run,sha string,size uint64,expected ReclamationFootprint)error{
 if expected.Identity==""||expected.Bytes!=size{return ErrReclamationProof}
 return withPinnedBaselineRun(w,s,id,scope,run,func(dir string,a IndependentObjectWitness)error{
  got,err:=boundedUSNFile(ctx,dir,a,"tasks.jsonl",sha,size,true,expected)
  if err==nil&&got!=expected{return ErrReclamationProof}
  return err
 })
}

// Only the exact reviewed immutable filenames may reach handle-based deletion.
// The public entry points independently bind the native leaf and custody proof.
func validBoundedRetirementFileName(name string)bool{
 return validUSNRetirementName(name)||validSecurityWorkingName(name)||validSecurityProcessingArtifact(name)||validSecurityRetentionReceiptName(name)||validSecurityReleaseReceiptName(name)||name=="pool-handoff.json"||name=="tasks.jsonl"||validBaselineSegmentName(name)
}
func validSecurityRetentionReceiptName(name string)bool{
 const prefix="security-processing.json.retention-"
 if !strings.HasPrefix(name,prefix)||!strings.HasSuffix(name,".json"){return false}
 digits:=strings.TrimSuffix(strings.TrimPrefix(name,prefix),".json")
 if len(digits)!=20{return false}
 seq,err:=strconv.ParseUint(digits,10,64)
 return err==nil&&seq!=0&&fmt.Sprintf("%020d",seq)==digits
}
func validSecurityProcessingArtifact(name string)bool{
 switch name{case "security-processing.json.pending","security-processing.json.group","security-processing.json.stage":return true}
 return false
}

func withPinnedSecurityState(w BoundedRootWitness,s IndependentWriterSIDs,fn func(string,IndependentObjectWitness)error)error{
 return withPinnedSecurityMetadataLeaf(w,s,ACLProducerState,fn)
}
func withPinnedSecurityMetadataLeaf(w BoundedRootWitness,s IndependentWriterSIDs,role IndependentACLRole,fn func(string,IndependentObjectWitness)error)error{
 if role!=ACLProducerState&&role!=ACLProducerRelease{return ErrAccountingAccess}
 root,err:=AdmitBoundedAccountingRoot(w.Spec,s,w.VolumeGUID)
 if err!=nil||!sameBoundedIdentity(root.Identity,w.Identity)||w.Spec.Role!=BoundedWorkingRoot{return errors.Join(err,ErrReclamationProof)}
 l,err:=NewFourProducerWindowsLayout(w.Spec.Path)
 if s.GovernedObservation!=""{l,err=NewFiveProducerWindowsLayout(w.Spec.Path)}
 if err!=nil{return err}
 p,err:=l.Producer(SecurityProducer)
 if err!=nil{return err}
 actual,err:=InspectBoundedLeaf(l,s,SecurityProducer,role)
 if err!=nil{return err}
 dir:=p.State
 if role==ACLProducerRelease{dir=p.Release}
 rel,err:=filepath.Rel(w.Spec.Path,dir)
 if err!=nil||!filepath.IsLocal(rel){return ErrReclamationProof}
 paths:=[]string{w.Spec.Path}
 for _,part:=range strings.Split(rel,"\\"){paths=append(paths,filepath.Join(paths[len(paths)-1],part))}
 var handles []windows.Handle
 defer func(){for i:=len(handles)-1;i>=0;i--{_ =windows.CloseHandle(handles[i])}}()
 expected:=w.Identity.FinalPath
 for i,path:=range paths{
  h,got,err:=openIndependentObject(path,true,false)
  if err!=nil{return err}
  handles=append(handles,h)
  if i>0{expected=strings.TrimRight(expected,"\\")+"\\"+filepath.Base(path)}
  if !nativePathMatch(got,w.Identity,expected)||i==0&&got.FileIndex!=w.Identity.FileIndex||i==len(paths)-1&&got.FileIndex!=actual.FileIndex{return ErrReclamationProof}
 }
 return fn(dir,actual)
}

func MeasureBoundedSecurityProcessingArtifact(ctx context.Context,w BoundedRootWitness,s IndependentWriterSIDs,name,sha string,size uint64)(ReclamationFootprint,error){
 var result ReclamationFootprint
 if !validSecurityProcessingArtifact(name){return result,ErrReclamationProof}
 err:=withPinnedSecurityState(w,s,func(dir string,a IndependentObjectWitness)error{
  var err error
  result,err=boundedUSNFile(ctx,dir,a,name,sha,size,false,ReclamationFootprint{})
  return err
 })
 return result,err
}
func DeleteBoundedSecurityProcessingArtifact(ctx context.Context,w BoundedRootWitness,s IndependentWriterSIDs,name,sha string,size uint64,expected ReclamationFootprint)error{
 if !validSecurityProcessingArtifact(name)||expected.Identity==""||expected.Bytes!=size{return ErrReclamationProof}
 return withPinnedSecurityState(w,s,func(dir string,a IndependentObjectWitness)error{
  got,err:=boundedUSNFile(ctx,dir,a,name,sha,size,true,expected)
  if err==nil&&got!=expected{return ErrReclamationProof}
  return err
 })
}

// Native baseline segment retirement accepts only the canonical fixed-width
// filenames and an exact length within the committed contiguous prefix.
// The caller must first validate the authority-owned retirement proof,
// including the run identity, durable head and exact segment digest.
const baselineTaskSegmentBytes uint64 = 16 << 20

func validBaselineSegmentName(name string) bool {
 if len(name)!=len("tasks-00000000000000000000.jsonl")||!strings.HasPrefix(name,"tasks-")||!strings.HasSuffix(name,".jsonl"){return false}
 v,err:=strconv.ParseUint(name[6:26],10,64)
 return err==nil&&v<=uint64(1<<63-1)/baselineTaskSegmentBytes&&fmt.Sprintf("tasks-%020d.jsonl",v)==name
}

func validBaselineSegmentExtent(name string,size uint64,head,tail int64) bool {
 if !validBaselineSegmentName(name)||size==0||size>baselineTaskSegmentBytes||head<0||tail<head{return false}
 index,_:=strconv.ParseUint(name[6:26],10,64)
 start:=index*baselineTaskSegmentBytes
 if start>uint64(head)||size>uint64(head)-start{return false}
 // Only the final segment of a completely committed traversal may be short.
 if size<baselineTaskSegmentBytes&&(head!=tail||start+size!=uint64(tail)){return false}
 return true
}

func MeasureBoundedBaselineTaskSegment(ctx context.Context,w BoundedRootWitness,s IndependentWriterSIDs,id ProducerID,scope,run,name,sha string,size uint64,head,tail int64)(ReclamationFootprint,error){
 var result ReclamationFootprint
 if !validBaselineSegmentExtent(name,size,head,tail){return result,ErrReclamationProof}
 err:=withPinnedBaselineRun(w,s,id,scope,run,func(dir string,a IndependentObjectWitness)error{
  var err error
  result,err=boundedUSNFile(ctx,dir,a,name,sha,size,false,ReclamationFootprint{})
  return err
 })
 return result,err
}

func DeleteBoundedBaselineTaskSegment(ctx context.Context,w BoundedRootWitness,s IndependentWriterSIDs,id ProducerID,scope,run,name,sha string,size uint64,head,tail int64,expected ReclamationFootprint)error{
 if !validBaselineSegmentExtent(name,size,head,tail)||expected.Identity==""||expected.Bytes!=size{return ErrReclamationProof}
 return withPinnedBaselineRun(w,s,id,scope,run,func(dir string,a IndependentObjectWitness)error{
  got,err:=boundedUSNFile(ctx,dir,a,name,sha,size,true,expected)
  if err==nil&&got!=expected{return ErrReclamationProof}
  return err
 })
}

// HashBoundedBaselineTaskSegment derives the digest from the native pinned
// file itself; no producer-supplied hash or path can authorize deletion.
func HashBoundedBaselineTaskSegment(ctx context.Context,w BoundedRootWitness,s IndependentWriterSIDs,id ProducerID,scope,run,name string,size uint64,head,tail int64)(string,ReclamationFootprint,error){
 var result ReclamationFootprint
 var sha string
 if !validBaselineSegmentExtent(name,size,head,tail){return "",result,ErrReclamationProof}
 err:=withPinnedBaselineRun(w,s,id,scope,run,func(dir string,a IndependentObjectWitness)error{
  var err error
  result,err=boundedRetirementFile(ctx,dir,a,name,"",size,false,ReclamationFootprint{},&sha)
  return err
 })
 return sha,result,err
}

// Read the immutable checkpoint snapshot with share-delete so a concurrent
// producer can atomically replace progress.json without a sharing failure.
func ReadBoundedBaselineProgress(w BoundedRootWitness,s IndependentWriterSIDs,id ProducerID,scope,run string)([]byte,error){
 var raw []byte
 err:=withPinnedBaselineRun(w,s,id,scope,run,func(dir string,a IndependentObjectWitness)error{
  path:=filepath.Join(dir,"progress.json")
  wide,err:=windows.UTF16PtrFromString(path);if err!=nil{return err}
  h,err:=windows.CreateFile(wide,windows.GENERIC_READ,windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,nil,windows.OPEN_EXISTING,windows.FILE_FLAG_OPEN_REPARSE_POINT,0)
  if err!=nil{return err}
  f:=os.NewFile(uintptr(h),path);if f==nil{_ =windows.CloseHandle(h);return ErrReclamationProof}
  defer f.Close()
  var before,after windows.ByHandleFileInformation
  if err:=windows.GetFileInformationByHandle(h,&before);err!=nil{return err}
  size:=uint64(before.FileSizeHigh)<<32|uint64(before.FileSizeLow)
  if size==0||size>16<<20||before.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT)!=0||before.NumberOfLinks!=1||before.VolumeSerialNumber!=a.VolumeSerial{return ErrReclamationProof}
  buf:=make([]uint16,32768)
  n,err:=windows.GetFinalPathNameByHandle(h,&buf[0],uint32(len(buf)),1)
  if err!=nil||n==0||n>=uint32(len(buf))||!strings.EqualFold(windows.UTF16ToString(buf[:n]),strings.TrimRight(a.FinalPath,"\\")+"\\progress.json"){return errors.Join(err,ErrReclamationProof)}
  raw,err=io.ReadAll(io.LimitReader(f,int64(size)+1))
  if err!=nil||uint64(len(raw))!=size{return errors.Join(err,ErrReclamationProof)}
  if err:=windows.GetFileInformationByHandle(h,&after);err!=nil||before.FileIndexHigh!=after.FileIndexHigh||before.FileIndexLow!=after.FileIndexLow||before.LastWriteTime!=after.LastWriteTime||before.FileSizeHigh!=after.FileSizeHigh||before.FileSizeLow!=after.FileSizeLow{return errors.Join(err,ErrReclamationProof)}
  return nil
 })
 return raw,err
}

// DiscardBoundedBaselineFloorStage is restricted to one exact, uncommitted
// authority metadata filename. Caller must hold the exclusive cleanup
// lease and have proved all producers stopped before inventory/recovery.
// It can never remove the committed floor or a task/evidence object.
func DiscardBoundedBaselineFloorStage(ctx context.Context,w BoundedRootWitness,s IndependentWriterSIDs,state,name string)(uint64,error){
 if !validBaselineFloorStageName(name){return 0,ErrReclamationProof}
 return discardBoundedFloorStage(ctx,w,s,state,name,1<<20)
}
func validBaselineFloorStageName(name string)bool{
 if len(name)!=len("baseline-floor-")+64+len(".json.stage")||!strings.HasPrefix(name,"baseline-floor-")||!strings.HasSuffix(name,".json.stage"){return false}
 digest:=name[len("baseline-floor-"):len("baseline-floor-")+64]
 _,err:=hex.DecodeString(digest)
 return err==nil&&digest==strings.ToLower(digest)
}

// Only exclusive startup after inventory may discard this exact authority
// stage. No temporary file can authorize retirement of source evidence.
const BoundedSecurityFloorStageName=".security-floor-stage"
func DiscardBoundedSecurityFloorStage(ctx context.Context,w BoundedRootWitness,s IndependentWriterSIDs,state string)(uint64,error){
 return discardBoundedFloorStage(ctx,w,s,state,BoundedSecurityFloorStageName,4<<20)
}
func discardBoundedFloorStage(ctx context.Context,w BoundedRootWitness,s IndependentWriterSIDs,state,name string,maxBytes uint64)(uint64,error){
 if ctx==nil{return 0,ErrReclamationProof}
 anchor,err:=InspectBoundedRetirementState(w,s);if err!=nil{return 0,err}
 if !strings.EqualFold(state,filepath.Join(w.Spec.Path,BoundedRetirementDirectoryName)){return 0,ErrReclamationProof}
 if err:=ctx.Err();err!=nil{return 0,err}
 path:=filepath.Join(state,name)
 wide,err:=windows.UTF16PtrFromString(path);if err!=nil{return 0,err}
 h,err:=windows.CreateFile(wide,windows.GENERIC_READ|windows.DELETE,windows.FILE_SHARE_READ,nil,windows.OPEN_EXISTING,windows.FILE_FLAG_OPEN_REPARSE_POINT,0)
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
 disposition:=byte(1)
 if err:=windows.SetFileInformationByHandle(h,4,&disposition,1);err!=nil{return 0,err}
 if err:=windows.CloseHandle(h);err!=nil{return 0,err}
 h=windows.InvalidHandle
 if _,err:=os.Lstat(path);!errors.Is(err,os.ErrNotExist){return 0,errors.Join(err,ErrReclamationProof)}
 return size,nil
}

// Retention receipts are reclaimed only from the exact native Security
// state directory, using the sequence and footprint sealed by its floor.
func MeasureBoundedSecurityRetentionReceipt(ctx context.Context,w BoundedRootWitness,s IndependentWriterSIDs,sequence uint64,sha string,size uint64)(ReclamationFootprint,error){
 var out ReclamationFootprint
 if sequence==0||size==0||size>8<<20{return out,ErrReclamationProof}
 name:=fmt.Sprintf("security-processing.json.retention-%020d.json",sequence)
 err:=withPinnedSecurityState(w,s,func(dir string,a IndependentObjectWitness)error{
  var err error
  out,err=boundedUSNFile(ctx,dir,a,name,sha,size,false,ReclamationFootprint{})
  return err
 })
 return out,err
}
func DeleteBoundedSecurityRetentionReceipt(ctx context.Context,w BoundedRootWitness,s IndependentWriterSIDs,sequence uint64,sha string,size uint64,expected ReclamationFootprint)error{
 if sequence==0||size==0||size>8<<20||expected.Identity==""||expected.Bytes!=size{return ErrReclamationProof}
 name:=fmt.Sprintf("security-processing.json.retention-%020d.json",sequence)
 return withPinnedSecurityState(w,s,func(dir string,a IndependentObjectWitness)error{
  got,err:=boundedUSNFile(ctx,dir,a,name,sha,size,true,expected)
  if err==nil&&got!=expected{return ErrReclamationProof}
  return err
 })
}

// MeasureSecurityContinuityBytes uses the identical classifier as startup
// inventory. The caller holds the exclusive native cleanup guard; capture
// may continue because its raw files are not part of this metadata ledger.
// Do not walk private payload trees or follow unknown directories.
func MeasureSecurityContinuityBytes(ctx context.Context,w BoundedRootWitness,s IndependentWriterSIDs,maxNodes uint64)(uint64,error){
 if ctx==nil||maxNodes==0{return 0,ErrReclamationProof}
 var total,nodes uint64
 for _,role:=range []IndependentACLRole{ACLProducerState,ACLProducerRelease}{
  err:=withPinnedSecurityMetadataLeaf(w,s,role,func(dir string,anchor IndependentObjectWitness)error{
   entries,err:=os.ReadDir(dir);if err!=nil{return err}
   for _,e:=range entries{
    if err:=ctx.Err();err!=nil{return err}
    if nodes>=maxNodes{return ErrReclamationProof};nodes++
    path:=filepath.Join(dir,e.Name())
    eligible:=IsSecurityContinuityFile(dir,path)
    if role==ACLProducerRelease{eligible=IsSecurityReleaseFile(dir,path)}
    if !eligible{continue}
    if !e.Type().IsRegular(){return ErrReclamationProof}
    h,actual,err:=openIndependentObject(path,false,false)
    if err!=nil{return err}
    var info windows.ByHandleFileInformation
    err=windows.GetFileInformationByHandle(h,&info)
    closeErr:=windows.CloseHandle(h)
    if err:=errors.Join(err,closeErr);err!=nil{return err}
    if !nativePathMatch(actual,anchor,strings.TrimRight(anchor.FinalPath,"\\")+"\\"+e.Name())||info.NumberOfLinks!=1||info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT!=0{return ErrReclamationProof}
    size:=uint64(info.FileSizeHigh)<<32|uint64(info.FileSizeLow)
    if size>^uint64(0)-total{return ErrReclamationProof}
    total+=size
   }
   return nil
  })
  if err!=nil{return 0,err}
 }
 return total,nil
}

func validSecurityReleaseReceiptName(name string)bool{
 if !strings.HasPrefix(name,"release-")||!strings.HasSuffix(name,".json"){return false}
 sha:=strings.TrimSuffix(strings.TrimPrefix(name,"release-"),".json")
 _,err:=hex.DecodeString(sha)
 return len(sha)==64&&sha==strings.ToLower(sha)&&err==nil
}
func MeasureBoundedSecurityReleaseReceipt(ctx context.Context,w BoundedRootWitness,s IndependentWriterSIDs,sha string,size uint64)(ReclamationFootprint,error){
 var out ReclamationFootprint
 name:="release-"+sha+".json"
 if !validSecurityReleaseReceiptName(name)||size==0||size>4<<20{return out,ErrReclamationProof}
 err:=withPinnedSecurityMetadataLeaf(w,s,ACLProducerRelease,func(dir string,a IndependentObjectWitness)error{
  var err error
  out,err=boundedUSNFile(ctx,dir,a,name,sha,size,false,ReclamationFootprint{})
  return err
 })
 return out,err
}
func DeleteBoundedSecurityReleaseReceipt(ctx context.Context,w BoundedRootWitness,s IndependentWriterSIDs,sha string,size uint64,expected ReclamationFootprint)error{
 name:="release-"+sha+".json"
 if !validSecurityReleaseReceiptName(name)||size==0||size>4<<20||expected.Identity==""||expected.Bytes!=size{return ErrReclamationProof}
 return withPinnedSecurityMetadataLeaf(w,s,ACLProducerRelease,func(dir string,a IndependentObjectWitness)error{
  got,err:=boundedUSNFile(ctx,dir,a,name,sha,size,true,expected)
  if err==nil&&got!=expected{return ErrReclamationProof}
  return err
 })
}

func MeasureBoundedClosedPoolHandoff(ctx context.Context,w BoundedRootWitness,lane BoundedProducerLane,s IndependentWriterSIDs,id,sha string,size uint64)(ReclamationFootprint,error){
 var out ReclamationFootprint
 if size==0||size>1<<20{return out,ErrReclamationProof}
 err:=withPinnedClosedPoolReceipt(w,lane,s,id,func(dir string,anchor IndependentObjectWitness)error{
  var err error
  out,err=boundedUSNFile(ctx,dir,anchor,"pool-handoff.json",sha,size,false,ReclamationFootprint{})
  return err
 })
 return out,err
}
func DeleteBoundedClosedPoolHandoff(ctx context.Context,w BoundedRootWitness,lane BoundedProducerLane,s IndependentWriterSIDs,id,sha string,size uint64,expected ReclamationFootprint)error{
 if size==0||size>1<<20||expected.Identity==""||expected.Bytes!=size{return ErrReclamationProof}
 return withPinnedClosedPoolReceipt(w,lane,s,id,func(dir string,anchor IndependentObjectWitness)error{
  got,err:=boundedUSNFile(ctx,dir,anchor,"pool-handoff.json",sha,size,true,expected)
  if err==nil&&got!=expected{return ErrReclamationProof}
  return err
 })
}


// No generic path is accepted. Only exact protected archive route names
// derived from the admitted USN lane and canonical source key are eligible.
func validProtectedArchiveFileName(name string)bool{
 if !strings.HasPrefix(name,".fi-route-"){return false}
 key:=strings.TrimPrefix(name,".fi-route-")
 switch{
 case strings.HasSuffix(key,".json"):key=strings.TrimSuffix(key,".json")
 case strings.HasSuffix(key,".payload"):key=strings.TrimSuffix(key,".payload")
 default:return false
 }
 b,err:=hex.DecodeString(key)
 return err==nil&&len(b)==32&&hex.EncodeToString(b)==key
}
func MeasureProtectedUSNArchiveFile(ctx context.Context,p BoundedPlacement,s IndependentWriterSIDs,lane BoundedProducerLane,guid,name,sha string,size,index uint64)(ReclamationFootprint,error){
 var out ReclamationFootprint
 if !validProtectedArchiveFileName(name)||strings.HasSuffix(name,".payload")&&index==0||strings.HasSuffix(name,".json")&&size>4096{return out,ErrReclamationProof}
 err:=WithPinnedProtectedUSNArchiveDirectory(p,s,lane,guid,func(dir string,a IndependentObjectWitness)error{
  if _,err:=os.Lstat(filepath.Join(dir,name+".open"));!errors.Is(err,os.ErrNotExist){return errors.Join(err,ErrReclamationProof)}
  var err error
  out,err=boundedRetirementFileWithIndex(ctx,dir,a,name,sha,size,false,ReclamationFootprint{},nil,index,true)
  return err
 })
 return out,err
}
func DeleteProtectedUSNArchiveFile(ctx context.Context,p BoundedPlacement,s IndependentWriterSIDs,lane BoundedProducerLane,guid,name,sha string,size,index uint64,expected ReclamationFootprint)error{
 if !validProtectedArchiveFileName(name)||expected.Identity==""||expected.Bytes!=size||strings.HasSuffix(name,".payload")&&index==0||strings.HasSuffix(name,".json")&&size>4096{return ErrReclamationProof}
 return WithPinnedProtectedUSNArchiveDirectory(p,s,lane,guid,func(dir string,a IndependentObjectWitness)error{
  if _,err:=os.Lstat(filepath.Join(dir,name+".open"));!errors.Is(err,os.ErrNotExist){return errors.Join(err,ErrReclamationProof)}
  got,err:=boundedRetirementFileWithIndex(ctx,dir,a,name,sha,size,true,expected,nil,index,true)
  if err==nil&&got!=expected{return ErrReclamationProof}
  return err
 })
}


func MeasureSpilloverClosedHandoff(ctx context.Context,p BoundedPlacement,s IndependentWriterSIDs,lane BoundedProducerLane,guid,id,sha string,size uint64)(ReclamationFootprint,error){
 var out ReclamationFootprint
 if size==0||size>1<<20{return out,ErrReclamationProof}
 err:=withPinnedSpilloverClosedReceipt(p,s,lane,guid,id,func(dir string,anchor IndependentObjectWitness)error{
  var err error
  out,err=boundedUSNFile(ctx,dir,anchor,"pool-handoff.json",sha,size,false,ReclamationFootprint{})
  return err
 })
 return out,err
}

func DeleteSpilloverClosedHandoff(ctx context.Context,p BoundedPlacement,s IndependentWriterSIDs,lane BoundedProducerLane,guid,id,sha string,size uint64,expected ReclamationFootprint)error{
 if size==0||size>1<<20||expected.Identity==""||expected.Bytes!=size{return ErrReclamationProof}
 return withPinnedSpilloverClosedReceipt(p,s,lane,guid,id,func(dir string,anchor IndependentObjectWitness)error{
  got,err:=boundedUSNFile(ctx,dir,anchor,"pool-handoff.json",sha,size,true,expected)
  if err==nil&&got!=expected{return ErrReclamationProof}
  return err
 })
}
