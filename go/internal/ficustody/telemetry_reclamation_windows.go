// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import(
 "context"
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "os"
 "path/filepath"
 "strings"

 "golang.org/x/sys/windows"
)

type TelemetryReclaimFootprint struct{
 Receipts,RetiredSource,Sealed ReclamationFootprint
}

// WithPinnedTelemetryReclamation binds the static installer namespace
// and holds both payload parents without share-delete. The caller must
// exclude competing mutation of the completed claim during the request.
func WithPinnedTelemetryReclamation(p BoundedPlacement,s IndependentWriterSIDs,w BoundedRootWitness,fn func(TelemetryPublicationPaths,IndependentObjectWitness,IndependentObjectWitness)error)error{
 if fn==nil{return ErrAccountingAccess}
 return WithPinnedSenderTelemetryRecoveryState(s,w,func(_ string,_ IndependentObjectWitness)error{
  paths,objects,err:=InspectTelemetryPublication(p,s,w)
  if err!=nil{return err}
  plan,err:=TelemetryPublicationInstallPlan(p,s)
  if err!=nil||len(plan)!=len(objects){return errors.Join(err,ErrReclamationProof)}
  var handles []windows.Handle
  defer func(){for i:=len(handles)-1;i>=0;i--{_ =windows.CloseHandle(handles[i])}}()
  var claim,sealed IndependentObjectWitness
  for i,item:=range plan{
   if item.Object.Path!=paths.Root&&item.Object.Path!=paths.ClaimRoot&&item.Object.Path!=paths.Sealed{continue}
   h,got,err:=openIndependentObject(item.Object.Path,true,false)
   if err!=nil{return err}
   handles=append(handles,h)
   if !nativePathMatch(got,w.Identity,objects[i].FinalPath)||got.FileIndex!=objects[i].FileIndex{return ErrReclamationProof}
   if item.Object.Path==paths.ClaimRoot{claim=got}
   if item.Object.Path==paths.Sealed{sealed=got}
  }
  if claim.FileIndex==0||sealed.FileIndex==0{return ErrReclamationProof}
  return fn(paths,claim,sealed)
 })
}

func MeasureTelemetryRetirement(ctx context.Context,paths TelemetryPublicationPaths,claim,sealed IndependentObjectWitness,id string,maxNodes uint64)(TelemetryReclaimFootprint,error){
 var out TelemetryReclaimFootprint
 if ctx==nil||len(id)>160||!validReclamationObjectID(id)||strings.HasSuffix(id,".")||maxNodes==0{return out,ErrReclamationProof}
 measure:=func(path,expected string,anchor IndependentObjectWitness,dir bool)(ReclamationFootprint,error){
  if _,err:=os.Lstat(path);errors.Is(err,os.ErrNotExist){return ReclamationFootprint{},nil}else if err!=nil{return ReclamationFootprint{},err}
  m:=nativeOccupancy{maxNodes:maxNodes,digest:sha256.New()}
  if err:=m.measureNativeTree(ctx,path,expected,anchor,dir,0);err!=nil{return ReclamationFootprint{},err}
  return ReclamationFootprint{Identity:hex.EncodeToString(m.digest.Sum(nil)),Bytes:m.bytes},nil
 }
 completed:=filepath.Join(paths.ClaimRoot,"completed-"+id)
 h,got,err:=openIndependentObject(completed,true,false)
 if err!=nil{return out,err}
 defer windows.CloseHandle(h)
 if !nativePathMatch(got,claim,strings.TrimRight(claim.FinalPath,"\\")+"\\completed-"+id){return out,ErrReclamationProof}
 // Preserve native identities of both receipts across payload deletion.
 rh:=sha256.New()
 for _,name:=range []string{"intent.json","acknowledgement.json"}{
  f,err:=measure(filepath.Join(completed,name),got.FinalPath+"\\"+name,got,false)
  if err!=nil||f.Identity==""||f.Bytes==0{return out,errors.Join(err,ErrReclamationProof)}
  if f.Bytes>^uint64(0)-out.Receipts.Bytes{return out,ErrReclamationProof}
  out.Receipts.Bytes+=f.Bytes
  rh.Write([]byte(f.Identity))
 }
 out.Receipts.Identity=hex.EncodeToString(rh.Sum(nil))
 out.RetiredSource,err=measure(filepath.Join(completed,"retired-source"),got.FinalPath+"\\retired-source",got,true)
 if err!=nil{return out,err}
 entries,err:=os.ReadDir(paths.Sealed)
 if err!=nil{return out,err}
 for _,e:=range entries{if strings.HasPrefix(strings.ToLower(e.Name()),strings.ToLower(".pool-stage-"+id+"-")){return out,ErrReclamationProof}}
 out.Sealed,err=measure(filepath.Join(paths.Sealed,"generation-"+id),sealed.FinalPath+"\\generation-"+id,sealed,true)
 return out,err
}
