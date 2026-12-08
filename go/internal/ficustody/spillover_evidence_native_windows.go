// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
 "context"
 "encoding/hex"
 "errors"
 "io"
 "os"
 "path/filepath"
 "strings"

 "golang.org/x/sys/windows"
)

// WithPinnedSpilloverEvidence opens the exact route intent and payload
// derived from an admitted lane and immutable key. Neither client paths
// nor file sizes are trusted. The callback runs with native ancestor
// handles and both file handles pinned; no write/delete sharing is
// permitted on the files. It grants no mutation or reclamation rights.
func WithPinnedSpilloverEvidence(ctx context.Context,p BoundedPlacement,s IndependentWriterSIDs,lane BoundedProducerLane,guid,key string,verify func([]byte,[]byte,IndependentObjectWitness)error)error{
 return withPinnedSpilloverEvidence(ctx,p,s,lane,guid,key,false,verify)
}

// WithPinnedProtectedUSNArchive admits only the exact preinstalled
// authority-controlled child of a USN pool partition. The same native
// identity and immutable file checks apply to both custody locations.
func WithPinnedProtectedUSNArchive(ctx context.Context,p BoundedPlacement,s IndependentWriterSIDs,lane BoundedProducerLane,guid,key string,verify func([]byte,[]byte,IndependentObjectWitness)error)error{
 if lane.Producer.ID!=USNProducer{return ErrAccountingAccess}
 return withPinnedSpilloverEvidence(ctx,p,s,lane,guid,key,true,verify)
}

func withPinnedSpilloverEvidence(ctx context.Context,p BoundedPlacement,s IndependentWriterSIDs,lane BoundedProducerLane,guid,key string,protected bool,verify func([]byte,[]byte,IndependentObjectWitness)error)error{
 if ctx==nil||verify==nil||len(key)!=64{return ErrAccountingAccess}
 decoded,err:=hex.DecodeString(key)
 if err!=nil||hex.EncodeToString(decoded)!=key{return ErrAccountingAccess}
 return withPinnedSpilloverDirectory(p,s,lane,guid,protected,func(path string,leaf IndependentObjectWitness)error{
 var files []*os.File
 defer func(){for _,f:=range files{_ =f.Close()}}()
 var payloadWitness IndependentObjectWitness
 read:=func(name string,max int64)([]byte,error){
  if err:=ctx.Err();err!=nil{return nil,err}
  full:=filepath.Join(path,name)
  if _,err:=os.Lstat(full+".open");!errors.Is(err,os.ErrNotExist){return nil,errors.Join(err,ErrReclamationProof)}
  wide,err:=windows.UTF16PtrFromString(full)
  if err!=nil{return nil,err}
  h,err:=windows.CreateFile(wide,windows.GENERIC_READ,windows.FILE_SHARE_READ,nil,windows.OPEN_EXISTING,windows.FILE_FLAG_OPEN_REPARSE_POINT,0)
  if err!=nil{return nil,err}
  f:=os.NewFile(uintptr(h),full)
  if f==nil{_ =windows.CloseHandle(h);return nil,ErrReclamationProof}
  files=append(files,f)
  var info windows.ByHandleFileInformation
  if err:=windows.GetFileInformationByHandle(h,&info);err!=nil{return nil,err}
  size:=uint64(info.FileSizeHigh)<<32|uint64(info.FileSizeLow)
  if size==0||size>uint64(max)||info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT)!=0||info.NumberOfLinks!=1||info.VolumeSerialNumber!=leaf.VolumeSerial{return nil,ErrReclamationProof}
  buf:=make([]uint16,32768)
  n,err:=windows.GetFinalPathNameByHandle(h,&buf[0],uint32(len(buf)),1)
  if err!=nil||n==0||n>=uint32(len(buf)){return nil,errors.Join(err,ErrReclamationProof)}
  final:=windows.UTF16ToString(buf[:n])
  if !strings.EqualFold(final,strings.TrimRight(leaf.FinalPath,"\\")+"\\"+name){return nil,ErrReclamationProof}
  raw,err:=io.ReadAll(io.LimitReader(f,int64(size)+1))
  if err!=nil||uint64(len(raw))!=size{return nil,errors.Join(err,ErrReclamationProof)}
  if strings.HasSuffix(name,".payload"){payloadWitness=IndependentObjectWitness{FinalPath:final,VolumeSerial:info.VolumeSerialNumber,FileIndex:uint64(info.FileIndexHigh)<<32|uint64(info.FileIndexLow)}}
  return raw,nil
 }
 prefix:=".fi-route-"+key
 intent,err:=read(prefix+".json",4096)
 if err!=nil{return err}
 payload,err:=read(prefix+".payload",512<<20)
 if err!=nil{return err}
 if payloadWitness.FileIndex==0{return ErrReclamationProof}
 return verify(intent,payload,payloadWitness)
 })
}


// WithPinnedProtectedUSNArchiveDirectory derives the exact protected
// destination from installed placement. This does not grant write rights;
// the storage authority's native token and accounting policy must do so.
func WithPinnedProtectedUSNArchiveDirectory(p BoundedPlacement,s IndependentWriterSIDs,lane BoundedProducerLane,guid string,fn func(string,IndependentObjectWitness)error)error{
 if lane.Producer.ID!=USNProducer||fn==nil{return ErrAccountingAccess}
 return withPinnedSpilloverDirectory(p,s,lane,guid,true,fn)
}

func withPinnedSpilloverDirectory(p BoundedPlacement,s IndependentWriterSIDs,lane BoundedProducerLane,guid string,protected bool,fn func(string,IndependentObjectWitness)error)error{
 admitted,err:=InspectProducerSpillover(p,s,lane,guid)
 if err!=nil{return err}
 parts,err:=PlanSpilloverPartitions(p)
 if err!=nil{return err}
 var path string
 for _,part:=range parts{if part.Lane==lane{path=part.Path}}
 if path==""{return ErrAccountingAccess}
 paths:=[]string{p.SenderPool.Path,filepath.Join(p.SenderPool.Path,SpilloverDirectoryName),path}
 leaf:=admitted.Partition
 if protected{
  if lane.Producer.ID!=USNProducer{return ErrAccountingAccess}
  path=filepath.Join(path,ProtectedUSNArchiveDirectoryName)
  var acl CustodyACLWitness
  leaf,acl,err=inspectIndependentPath(p.SenderPool.Path,path,true)
  if err!=nil{return err}
  want,err:=ProtectedUSNArchiveACL(s)
  if err!=nil{return err}
  if err:=exactRetirementACL(acl,want);err!=nil{return err}
  if leaf.FileIndex==0||!nativePathMatch(leaf,admitted.Partition,strings.TrimRight(admitted.Partition.FinalPath,"\\")+"\\"+ProtectedUSNArchiveDirectoryName){return ErrReclamationProof}
  paths=append(paths,path)
 }
 var handles []windows.Handle
 defer func(){for i:=len(handles)-1;i>=0;i--{_ =windows.CloseHandle(handles[i])}}()
 expected:=admitted.Pool.Identity.FinalPath
 for i,dir:=range paths{
  h,w,err:=openIndependentObject(dir,true,false)
  if err!=nil{return err}
  handles=append(handles,h)
  if i>0{expected=strings.TrimRight(expected,"\\")+"\\"+filepath.Base(dir)}
  if !nativePathMatch(w,admitted.Pool.Identity,expected)||i==0&&w.FileIndex!=admitted.Pool.Identity.FileIndex||i==2&&w.FileIndex!=admitted.Partition.FileIndex||i==len(paths)-1&&w.FileIndex!=leaf.FileIndex{return ErrReclamationProof}
 }
 again,err:=InspectProducerSpillover(p,s,lane,guid)
 if err!=nil||again!=admitted{return errors.Join(err,ErrReclamationProof)}
 if protected{
  got,acl,err:=inspectIndependentPath(p.SenderPool.Path,path,true)
  if err!=nil{return err}
  want,err:=ProtectedUSNArchiveACL(s)
  if err!=nil{return err}
  if !sameBoundedIdentity(got,leaf){return ErrReclamationProof}
  if err:=exactRetirementACL(acl,want);err!=nil{return err}
 }
 return fn(path,leaf)
}
