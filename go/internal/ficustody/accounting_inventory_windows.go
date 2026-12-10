// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "fmt"
 "hash"
 "os"
 "path/filepath"
 "strings"

 "golang.org/x/sys/windows"
)

// Native occupancy is logical unnamed-stream file length, not allocated
// clusters. Physical free-space admission is an additional independent
// guard. The inventory caller MUST quiesce every writer before readback;
// this routine cannot establish quiescence on its own.
const maxInventoryDepth=128

type nativeOccupancy struct{
 bytes,nodes uint64
 // A digest is required for reclamation footprints. Exclusive startup
 // occupancy does not consume a namespace digest and explicitly omits it.
 digest hash.Hash
 maxNodes uint64
 // Optional partition of a measured file into the volume metadata
 // domain. The full native witness and total remain unchanged.
 metadataFile func(string)bool
 metadataBytes uint64
 continuityFile func(string)bool
 continuityBytes uint64
}

func nativePathMatch(w,anchor IndependentObjectWitness,expected string)bool{
 return w.FileIndex!=0&&w.VolumeSerial==anchor.VolumeSerial&&strings.EqualFold(w.FinalPath,expected)
}

// measureNativeTree holds every ancestor without share-delete while
// walking its children. Native handle checks reject reparse points and
// hard-linked files, even when directory enumeration mislabels them.
func(m *nativeOccupancy) measureNativeTree(ctx context.Context,path,expected string,anchor IndependentObjectWitness,dir bool,depth int)error{
 if err:=ctx.Err();err!=nil{return err}
 if depth>maxInventoryDepth||m.nodes>=m.maxNodes{return errors.New("FI native occupancy inventory bound exceeded")}
 var info windows.ByHandleFileInformation
 h,w,err:=openIndependentObjectWithInfo(path,dir,false,&info)
 if err!=nil{return err}
 defer windows.CloseHandle(h)
 if !nativePathMatch(w,anchor,expected){return ErrReclamationProof}
 if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT!=0||(!dir&&info.NumberOfLinks!=1){return ErrReclamationProof}
 size:=uint64(info.FileSizeHigh)<<32|uint64(info.FileSizeLow)
 if dir{size=0}
 if size>^uint64(0)-m.bytes{return ErrReclamationProof}
 m.bytes+=size
 if !dir&&m.metadataFile!=nil&&m.metadataFile(path){m.metadataBytes+=size}
 if !dir&&m.continuityFile!=nil&&m.continuityFile(path){m.continuityBytes+=size}
 m.nodes++
 // A namespace/metadata witness, NOT a content-integrity digest.
 // Exact content/custody proof remains the retirement policy's job.
 if m.digest!=nil{
  fmt.Fprintf(m.digest,"%q|%t|%d|%d|%d|%d\n",strings.ToLower(w.FinalPath),dir,w.FileIndex,size,info.LastWriteTime.HighDateTime,info.LastWriteTime.LowDateTime)
 }
 if !dir{return nil}
 entries,err:=os.ReadDir(path)
 if err!=nil{return err}
 for _,e:=range entries{
  if err:=m.measureNativeTree(ctx,filepath.Join(path,e.Name()),strings.TrimRight(expected,"\\")+"\\"+e.Name(),anchor,e.IsDir(),depth+1);err!=nil{return err}
 }
 return nil
}

func sameBoundedIdentity(a,b IndependentObjectWitness)bool{
 return a.FileIndex!=0&&a.FileIndex==b.FileIndex&&a.VolumeSerial==b.VolumeSerial&&strings.EqualFold(a.FinalPath,b.FinalPath)&&a.ACLSHA256==b.ACLSHA256
}

// measureAdmittedBoundedRoot reopens the exact installer-admitted root.
// An altered ACL, changed root identity, or native volume alias fails.
func measureAdmittedBoundedRoot(ctx context.Context,w BoundedRootWitness,child string,maxNodes uint64)(ReclamationFootprint,error){
 return measureAdmittedBoundedRootObject(ctx,w,child,maxNodes,false)
}

// Pool tombstones are a closed internal namespace, never arbitrary
// caller-supplied dot paths. Only the explicit pool measurement wrapper
// can select such a name.
func measureAdmittedBoundedRootObject(ctx context.Context,w BoundedRootWitness,child string,maxNodes uint64,poolObject bool)(ReclamationFootprint,error){
 return measureAdmittedBoundedRootMode(ctx,w,child,maxNodes,poolObject,true)
}

// Only full-root, quiescent accounting inventory may omit the digest.
// A reclamation footprint must always retain its exact identity.
func measureAdmittedBoundedRootMode(ctx context.Context,w BoundedRootWitness,child string,maxNodes uint64,poolObject,withDigest bool)(ReclamationFootprint,error){
 if !withDigest&&(child!=""||poolObject){return ReclamationFootprint{},ErrReclamationProof}
 if ctx==nil||maxNodes==0||w.Spec.Path==""||w.VolumeGUID==""{return ReclamationFootprint{},ErrReclamationProof}
 if child!=""&&!validReclamationObjectID(child){
  if !poolObject||w.Spec.Role!=BoundedSenderPool||!strings.HasPrefix(child,".pool-delivered-")||!validReclamationObjectID(strings.TrimPrefix(child,".pool-delivered-")){return ReclamationFootprint{},ErrReclamationProof}
 }
 current,_,guid,err:=openBoundedRoot(w.Spec.Path)
 if err!=nil{return ReclamationFootprint{},err}
 if !sameBoundedIdentity(current,w.Identity)||!strings.EqualFold(guid,w.VolumeGUID){return ReclamationFootprint{},ErrReclamationProof}
 h,anchor,err:=openIndependentObject(w.Spec.Path,true,false)
 if err!=nil{return ReclamationFootprint{},err}
 defer windows.CloseHandle(h)
 if !nativePathMatch(anchor,current,current.FinalPath)||anchor.FileIndex!=current.FileIndex{return ReclamationFootprint{},ErrReclamationProof}
 path,expected,dir:=w.Spec.Path,anchor.FinalPath,true
 if child!=""{
  path=filepath.Join(path,child)
  expected=strings.TrimRight(expected,"\\")+"\\"+child
  info,err:=os.Lstat(path)
  if errors.Is(err,os.ErrNotExist){return ReclamationFootprint{},nil}
  if err!=nil{return ReclamationFootprint{},err}
  dir=info.IsDir()
 }
 m:=nativeOccupancy{maxNodes:maxNodes}
 if withDigest{m.digest=sha256.New()}
 if err:=m.measureNativeTree(ctx,path,expected,anchor,dir,0);err!=nil{return ReclamationFootprint{},err}
 after,_,guid,err:=openBoundedRoot(w.Spec.Path)
 if err!=nil{return ReclamationFootprint{},err}
 if !sameBoundedIdentity(after,w.Identity)||!strings.EqualFold(guid,w.VolumeGUID){return ReclamationFootprint{},ErrReclamationProof}
 // Zero-length existing objects are not absent. Refuse to use them
 // as reclamation targets; startup inventory may still count them.
 if child!=""&&m.bytes==0&&!poolObject{return ReclamationFootprint{},ErrReclamationProof}
 var identity string
 if m.digest!=nil{identity=hex.EncodeToString(m.digest.Sum(nil))}
 return ReclamationFootprint{Identity:identity,Bytes:m.bytes},nil
}

// MeasureBoundedRootInventory is used only during exclusive startup
// reconciliation. Root IDs are the admitted native final paths, not drive
// letters. An over-limit root is still inventoried; admission will deny
// growth until trusted reclamation or operator reconciliation.
func MeasureBoundedRootInventory(ctx context.Context,roots []BoundedRootWitness,maxNodesPerRoot uint64)([]AccountedRoot,error){
 if len(roots)==0||maxNodesPerRoot==0{return nil,ErrReclamationProof}
 out:=make([]AccountedRoot,0,len(roots))
 seen:=map[string]bool{}
 for _,w:=range roots{
  id:=strings.ToLower(w.Identity.FinalPath)
  if id==""||seen[id]||w.Spec.MaxBytes==0||w.Spec.MinFreeBytes==0{return nil,ErrReclamationProof}
  seen[id]=true
  f,err:=measureAdmittedBoundedRootMode(ctx,w,"",maxNodesPerRoot,false,false)
  if err!=nil{return nil,err}
  out=append(out,AccountedRoot{ID:id,VolumeID:strings.ToLower(w.VolumeGUID),LimitBytes:w.Spec.MaxBytes,MinFreeBytes:w.Spec.MinFreeBytes,UsedBytes:f.Bytes})
 }
 return out,nil
}

// MeasureBoundedReclamationObject measures one direct child of an admitted
// root while its owner excludes competing mutations. It supplies only a
// native footprint; it does not prove delivery, custody or permission to
// remove that object. The installed policy must prove those separately.
func MeasureBoundedReclamationObject(ctx context.Context,w BoundedRootWitness,child string,maxNodes uint64)(ReclamationFootprint,error){
 if child==""{return ReclamationFootprint{},ErrReclamationProof}
 return measureAdmittedBoundedRoot(ctx,w,child,maxNodes)
}

// NativeVolumeFreeBytes reads available bytes by verified volume GUID,
// never via a caller-selected drive alias.
func NativeVolumeFreeBytes(guid string)(uint64,error){
 g:=strings.ToLower(guid)
 if !strings.HasPrefix(g,"\\\\?\\volume{")||!strings.HasSuffix(g,"}\\")||len(g)!=49{return 0,ErrReclamationProof}
 // Canonical GUID shape, no nested path components or alternate streams.
 body:=g[len("\\\\?\\volume{"):len(g)-2]
 if len(body)!=36{return 0,ErrReclamationProof}
 for i,c:=range body{
  if i==8||i==13||i==18||i==23{if c!='-'{return 0,ErrReclamationProof};continue}
  if !(c>='0'&&c<='9'||c>='a'&&c<='f'){return 0,ErrReclamationProof}
 }
 p,err:=windows.UTF16PtrFromString(guid);if err!=nil{return 0,err}
 var available,total,free uint64
 if err:=windows.GetDiskFreeSpaceEx(p,&available,&total,&free);err!=nil{return 0,err}
 return available,nil
}

// BoundedPoolGenerationFootprint measures both possible native aliases
// of one generation, not an entire pool or a client-reported byte count.
// An empty tombstone is still present and has a nonempty identity; it
// must be removed and verified separately before declaring absence.
type BoundedPoolGenerationFootprint struct{
 Active,Delivered ReclamationFootprint
}
func MeasureBoundedPoolGeneration(ctx context.Context,w BoundedRootWitness,id string,maxNodes uint64)(BoundedPoolGenerationFootprint,error){
 var zero BoundedPoolGenerationFootprint
 if ctx==nil||w.Spec.Role!=BoundedSenderPool||len(id)>160||!validReclamationObjectID(id)||strings.HasSuffix(id,".")||maxNodes==0{return zero,ErrReclamationProof}
 // An uncommitted copy for this same generation cannot be ignored.
 // Other generations may stage and deliver concurrently.
 entries,err:=os.ReadDir(w.Spec.Path)
 if err!=nil{return zero,err}
 prefix:=strings.ToLower(".pool-stage-"+id+"-")
 for _,e:=range entries{
  if strings.HasPrefix(strings.ToLower(e.Name()),prefix){return zero,ErrReclamationProof}
 }
 active,err:=measureAdmittedBoundedRootObject(ctx,w,"generation-"+id,maxNodes,true)
 if err!=nil{return zero,err}
 delivered,err:=measureAdmittedBoundedRootObject(ctx,w,".pool-delivered-"+id,maxNodes,true)
 if err!=nil{return zero,err}
 if active.Identity!=""&&delivered.Identity!=""{return zero,ErrReclamationProof}
 return BoundedPoolGenerationFootprint{Active:active,Delivered:delivered},nil
}

// MeasureBoundedClosedPoolReceipt verifies the exact frozen-claim root
// and measures one closed receipt directory through native ancestry.
// Caller must supply the admitted lane and exclude mutation of this
// receipt while validating the ACK. This never reads private producer
// capture/state/work.
func MeasureBoundedClosedPoolReceipt(ctx context.Context,w BoundedRootWitness,lane BoundedProducerLane,s IndependentWriterSIDs,id string,maxNodes uint64)(ReclamationFootprint,error){
 var out ReclamationFootprint
 if ctx==nil||maxNodes==0{return out,ErrReclamationProof}
 err:=withPinnedClosedPoolReceipt(w,lane,s,id,func(path string,anchor IndependentObjectWitness)error{
  m:=nativeOccupancy{digest:sha256.New(),maxNodes:maxNodes}
  if err:=m.measureNativeTree(ctx,path,anchor.FinalPath,anchor,true,0);err!=nil{return err}
  if m.bytes==0{return ErrReclamationProof}
  out=ReclamationFootprint{Identity:hex.EncodeToString(m.digest.Sum(nil)),Bytes:m.bytes}
  return nil
 })
 return out,err
}
func withPinnedClosedPoolReceipt(w BoundedRootWitness,lane BoundedProducerLane,s IndependentWriterSIDs,id string,fn func(string,IndependentObjectWitness)error)error{
 return withPinnedNamedSenderReceipt(w,lane,s,"pool-closed-",id,fn)
}

func withPinnedNamedSenderReceipt(w BoundedRootWitness,lane BoundedProducerLane,s IndependentWriterSIDs,prefix,id string,fn func(string,IndependentObjectWitness)error)error{
 if (prefix!="pool-closed-"&&prefix!="rolling-retired-"&&prefix!="rolling-closed-")||fn==nil||w.Spec.Role!=BoundedWorkingRoot||lane.WorkingRoot!=w.Spec.Path||lane.Drive!=w.Spec.Drive||len(id)>160||!validReclamationObjectID(id)||strings.HasSuffix(id,"."){return ErrReclamationProof}
 layout,err:=NewFourProducerWindowsLayout(w.Spec.Path)
 if s.GovernedObservation!=""{layout,err=NewFiveProducerWindowsLayout(w.Spec.Path)}
 if err!=nil{return err}
 exact,err:=layout.Producer(lane.Producer.ID)
 if err!=nil{return err}
 exact.SenderStage=""
 if exact!=lane.Producer{return ErrReclamationProof}
 root,err:=AdmitBoundedAccountingRoot(w.Spec,s,w.VolumeGUID)
 if err!=nil{return err}
 if !sameBoundedIdentity(root.Identity,w.Identity){return ErrReclamationProof}
 frozen,err:=InspectBoundedLeaf(layout,s,lane.Producer.ID,ACLSenderFrozen)
 if err!=nil{return err}
 h,current,err:=openIndependentObject(lane.Producer.FrozenRaw,true,false)
 if err!=nil{return err}
 defer windows.CloseHandle(h)
 if current.FileIndex!=frozen.FileIndex||!nativePathMatch(current,root.Identity,frozen.FinalPath){return ErrReclamationProof}
 name:=prefix+id
 path:=filepath.Join(lane.Producer.FrozenRaw,name)
 ch,cw,err:=openIndependentObject(path,true,false)
 if err!=nil{return err}
 defer windows.CloseHandle(ch)
 if !nativePathMatch(cw,root.Identity,strings.TrimRight(frozen.FinalPath,"\\")+"\\"+name){return ErrReclamationProof}
 if err:=fn(path,cw);err!=nil{return err}
 after,err:=AdmitBoundedAccountingRoot(w.Spec,s,w.VolumeGUID)
 if err!=nil{return err}
 if !sameBoundedIdentity(after.Identity,w.Identity){return ErrReclamationProof}
 return nil
}

// BoundedWorkingClaimFootprint separates immutable handoff receipts
// from the three reclaimable copies. Receipt bytes are never credited
// by this operation. A present empty directory is not absence.
type BoundedWorkingClaimFootprint struct{
 Receipts,RetiredSource,Snapshot,Sealed ReclamationFootprint
}
func MeasureBoundedActiveWorkingClaim(ctx context.Context,w BoundedRootWitness,lane BoundedProducerLane,s IndependentWriterSIDs,maxNodes uint64)(BoundedWorkingClaimFootprint,error){
 var zero BoundedWorkingClaimFootprint
 if ctx==nil||maxNodes==0||w.Spec.Role!=BoundedWorkingRoot||lane.WorkingRoot!=w.Spec.Path||lane.Drive!=w.Spec.Drive{return zero,ErrReclamationProof}
 layout,err:=NewFourProducerWindowsLayout(w.Spec.Path)
 if s.GovernedObservation!=""{layout,err=NewFiveProducerWindowsLayout(w.Spec.Path)}
 if err!=nil{return zero,err}
 exact,err:=layout.Producer(lane.Producer.ID)
 if err!=nil{return zero,err}
 exact.SenderStage=""
 if exact!=lane.Producer{return zero,ErrReclamationProof}
 root,err:=AdmitBoundedAccountingRoot(w.Spec,s,w.VolumeGUID)
 if err!=nil{return zero,err}
 if !sameBoundedIdentity(root.Identity,w.Identity){return zero,ErrReclamationProof}
 // Pin the installed root and frozen namespace while measuring the
 // exact active claim. Verify the source spool boundary independently.
 rh,rw,err:=openIndependentObject(w.Spec.Path,true,false)
 if err!=nil{return zero,err}
 defer windows.CloseHandle(rh)
 if rw.FileIndex!=root.Identity.FileIndex||!nativePathMatch(rw,root.Identity,root.Identity.FinalPath){return zero,ErrReclamationProof}
 spool,err:=InspectIndependentLeaf(layout,s,lane.Producer.ID,ACLProducerSpool)
 if err!=nil{return zero,err}
 if spool.VolumeSerial!=root.Identity.VolumeSerial{return zero,ErrReclamationProof}
 sh,sw,err:=openIndependentObject(lane.Producer.Spool,true,false)
 if err!=nil{return zero,err}
 defer windows.CloseHandle(sh)
 if sw.FileIndex!=spool.FileIndex||!nativePathMatch(sw,root.Identity,spool.FinalPath){return zero,ErrReclamationProof}
 frozen,err:=InspectBoundedLeaf(layout,s,lane.Producer.ID,ACLSenderFrozen)
 if err!=nil{return zero,err}
 h,current,err:=openIndependentObject(lane.Producer.FrozenRaw,true,false)
 if err!=nil{return zero,err}
 defer windows.CloseHandle(h)
 if current.FileIndex!=frozen.FileIndex||!nativePathMatch(current,root.Identity,frozen.FinalPath){return zero,ErrReclamationProof}
 out,err:=measurePinnedActiveClaim(ctx,lane.Producer.FrozenRaw,frozen,root.Identity,maxNodes)
 if err!=nil{return zero,err}
 after,err:=AdmitBoundedAccountingRoot(w.Spec,s,w.VolumeGUID)
 if err!=nil{return zero,err}
 if !sameBoundedIdentity(after.Identity,w.Identity){return zero,ErrReclamationProof}
 return out,nil
}

// Measure only the exact active claim under an already pinned, verified
// sender-frozen leaf. The caller owns native ancestry admission.
func measurePinnedActiveClaim(ctx context.Context,frozenPath string,frozen,root IndependentObjectWitness,maxNodes uint64)(BoundedWorkingClaimFootprint,error){
 var zero BoundedWorkingClaimFootprint
 path:=filepath.Join(frozenPath,"active-claim")
 expected:=strings.TrimRight(frozen.FinalPath,"\\")+"\\active-claim"
 ch,cw,err:=openIndependentObject(path,true,false)
 if err!=nil{return zero,err}
 defer windows.CloseHandle(ch)
 if !nativePathMatch(cw,root,expected){return zero,ErrReclamationProof}
 entries,err:=os.ReadDir(path)
 if err!=nil{return zero,err}
 for _,entry:=range entries{
  switch entry.Name(){
  case "intent.json","pool-handoff.json","pool-source-retired.json":
   if !entry.Type().IsRegular(){return zero,ErrReclamationProof}
  case "retired-source","snapshot","sealed":
   if !entry.IsDir()||entry.Type()&os.ModeSymlink!=0{return zero,ErrReclamationProof}
  default:return zero,ErrReclamationProof
  }
 }
 receipts:=nativeOccupancy{digest:sha256.New(),maxNodes:maxNodes}
 fmt.Fprintf(receipts.digest,"claim:%d\n",cw.FileIndex)
 for _,name:=range []string{"intent.json","pool-handoff.json","pool-source-retired.json"}{
  if err:=receipts.measureNativeTree(ctx,filepath.Join(path,name),expected+"\\"+name,root,false,0);err!=nil{return zero,err}
 }
 if receipts.bytes==0{return zero,ErrReclamationProof}
 out:=BoundedWorkingClaimFootprint{Receipts:ReclamationFootprint{Identity:hex.EncodeToString(receipts.digest.Sum(nil)),Bytes:receipts.bytes}}
 for _,target:=range []struct{name string;value *ReclamationFootprint}{
  {"retired-source",&out.RetiredSource},{"snapshot",&out.Snapshot},{"sealed",&out.Sealed},
 }{
  child:=filepath.Join(path,target.name)
  if _,err:=os.Lstat(child);errors.Is(err,os.ErrNotExist){continue}else if err!=nil{return zero,err}
  m:=nativeOccupancy{digest:sha256.New(),maxNodes:maxNodes}
  if err:=m.measureNativeTree(ctx,child,expected+"\\"+target.name,root,true,0);err!=nil{return zero,err}
  *target.value=ReclamationFootprint{Identity:hex.EncodeToString(m.digest.Sum(nil)),Bytes:m.bytes}
 }
 return out,nil
}


// withPinnedSenderSpilloverClaim independently admits the exact installed
// spillover partition, spool and frozen leaf. Native handles pin the
// namespace during measurement; the caller excludes a competing sender
// claim transaction. No client paths are accepted.
func withPinnedSenderSpilloverClaim(p BoundedPlacement,s IndependentWriterSIDs,lane BoundedProducerLane,guid string,fn func(SenderSpilloverWitness)error)error{
 if fn==nil{return ErrReclamationProof}
 before,err:=InspectSenderSpillover(p,s,lane,guid)
 if err!=nil{return err}
 paths:=[]struct{path string;w IndependentObjectWitness}{
  {p.SenderPool.Path,before.Partition.Pool.Identity},
  {filepath.Dir(before.ClaimPath),before.Partition.Partition},
  {before.SpoolPath,before.Spool},
  {before.ClaimPath,before.ClaimRoot},
 }
 var handles []windows.Handle
 defer func(){for i:=len(handles)-1;i>=0;i--{_ =windows.CloseHandle(handles[i])}}()
 for _,item:=range paths{
  h,got,err:=openIndependentObject(item.path,true,false)
  if err!=nil{return err}
  handles=append(handles,h)
  if got.FileIndex!=item.w.FileIndex||!nativePathMatch(got,item.w,item.w.FinalPath){return ErrReclamationProof}
 }
 again,err:=InspectSenderSpillover(p,s,lane,guid)
 if err!=nil{return err}
 if before!=again{return ErrReclamationProof}
 if err:=fn(before);err!=nil{return err}
 after,err:=InspectSenderSpillover(p,s,lane,guid)
 if err!=nil{return err}
 if after!=before{return ErrReclamationProof}
 return nil
}

func MeasureSpilloverActiveClaim(ctx context.Context,p BoundedPlacement,s IndependentWriterSIDs,lane BoundedProducerLane,guid string,maxNodes uint64)(BoundedWorkingClaimFootprint,error){
 var out BoundedWorkingClaimFootprint
 if ctx==nil||maxNodes==0{return out,ErrReclamationProof}
 err:=withPinnedSenderSpilloverClaim(p,s,lane,guid,func(w SenderSpilloverWitness)error{
  var err error
  out,err=measurePinnedActiveClaim(ctx,w.ClaimPath,w.ClaimRoot,w.Partition.Pool.Identity,maxNodes)
  return err
 })
 return out,err
}

func withPinnedSpilloverClosedReceipt(p BoundedPlacement,s IndependentWriterSIDs,lane BoundedProducerLane,guid,id string,fn func(string,IndependentObjectWitness)error)error{
 return withPinnedNamedSpilloverReceipt(p,s,lane,guid,"pool-closed-",id,fn)
}

func withPinnedNamedSpilloverReceipt(p BoundedPlacement,s IndependentWriterSIDs,lane BoundedProducerLane,guid,prefix,id string,fn func(string,IndependentObjectWitness)error)error{
 if (prefix!="pool-closed-"&&prefix!="rolling-retired-"&&prefix!="rolling-closed-")||fn==nil||len(id)>160||!validReclamationObjectID(id)||strings.HasSuffix(id,"."){return ErrReclamationProof}
 return withPinnedSenderSpilloverClaim(p,s,lane,guid,func(w SenderSpilloverWitness)error{
  name:=prefix+id
  path:=filepath.Join(w.ClaimPath,name)
  h,got,err:=openIndependentObject(path,true,false)
  if err!=nil{return err}
  defer windows.CloseHandle(h)
  if !nativePathMatch(got,w.ClaimRoot,strings.TrimRight(w.ClaimRoot.FinalPath,"\\")+"\\"+name){return ErrReclamationProof}
  return fn(path,got)
 })
}

func MeasureSpilloverClosedReceipt(ctx context.Context,p BoundedPlacement,s IndependentWriterSIDs,lane BoundedProducerLane,guid,id string,maxNodes uint64)(ReclamationFootprint,error){
 var out ReclamationFootprint
 if ctx==nil||maxNodes==0{return out,ErrReclamationProof}
 err:=withPinnedSpilloverClosedReceipt(p,s,lane,guid,id,func(path string,got IndependentObjectWitness)error{
  m:=nativeOccupancy{digest:sha256.New(),maxNodes:maxNodes}
  if err:=m.measureNativeTree(ctx,path,got.FinalPath,got,true,0);err!=nil{return err}
  if m.bytes==0{return ErrReclamationProof}
  out=ReclamationFootprint{Identity:hex.EncodeToString(m.digest.Sum(nil)),Bytes:m.bytes}
  return nil
 })
 return out,err
}


// Native retired claims retain three immutable receipts on the metadata
// account and only retired-source payload on the producer account. The
// spillover route charges both to its exact shared partition.
type NativeRetiredClaimFootprint struct{
 Receipts,Payload ReclamationFootprint
}

func measureNativeRetiredClaim(ctx context.Context,path string,anchor IndependentObjectWitness,maxNodes uint64)(NativeRetiredClaimFootprint,error){
 return measureNativeClaim(ctx,path,anchor,maxNodes,false)
}

func measureNativeClaim(ctx context.Context,path string,anchor IndependentObjectWitness,maxNodes uint64,closed bool)(NativeRetiredClaimFootprint,error){
 var zero NativeRetiredClaimFootprint
 if ctx==nil||maxNodes==0{return zero,ErrReclamationProof}
 entries,err:=os.ReadDir(path)
 if err!=nil{return zero,err}
 for _,e:=range entries{
  switch e.Name(){
  case "intent.json","rolling-active-inventory.json","rolling-acknowledgement.json":
   if !e.Type().IsRegular(){return zero,ErrReclamationProof}
  case "rolling-pool-handoff.json":
   if !closed||!e.Type().IsRegular(){return zero,ErrReclamationProof}
  case "retired-source":
   if !e.IsDir()||e.Type()&os.ModeSymlink!=0{return zero,ErrReclamationProof}
  default:return zero,ErrReclamationProof
  }
 }
 m:=nativeOccupancy{digest:sha256.New(),maxNodes:maxNodes}
 fmt.Fprintf(m.digest,"native-claim:%d\n",anchor.FileIndex)
 names:=[]string{"intent.json","rolling-active-inventory.json"}
 if closed{
  names=append(names,"rolling-pool-handoff.json")
  if _,err:=os.Lstat(filepath.Join(path,"rolling-acknowledgement.json"));err==nil{names=append(names,"rolling-acknowledgement.json")}else if !errors.Is(err,os.ErrNotExist){return zero,err}
 }else{names=append(names,"rolling-acknowledgement.json")}
 for _,name:=range names{
  if err:=m.measureNativeTree(ctx,filepath.Join(path,name),strings.TrimRight(anchor.FinalPath,"\\")+"\\"+name,anchor,false,0);err!=nil{return zero,err}
 }
 if m.bytes==0{return zero,ErrReclamationProof}
 out:=NativeRetiredClaimFootprint{Receipts:ReclamationFootprint{Identity:hex.EncodeToString(m.digest.Sum(nil)),Bytes:m.bytes}}
 child:=filepath.Join(path,"retired-source")
 if _,err:=os.Lstat(child);errors.Is(err,os.ErrNotExist){return out,nil}else if err!=nil{return zero,err}
 if m.nodes>=maxNodes{return zero,ErrReclamationProof}
 payload:=nativeOccupancy{digest:sha256.New(),maxNodes:maxNodes-m.nodes}
 if err:=payload.measureNativeTree(ctx,child,strings.TrimRight(anchor.FinalPath,"\\")+"\\retired-source",anchor,true,0);err!=nil{return zero,err}
 out.Payload=ReclamationFootprint{Identity:hex.EncodeToString(payload.digest.Sum(nil)),Bytes:payload.bytes}
 return out,nil
}

func MeasureBoundedNativeRetiredClaim(ctx context.Context,w BoundedRootWitness,lane BoundedProducerLane,s IndependentWriterSIDs,id string,maxNodes uint64)(NativeRetiredClaimFootprint,error){
 var out NativeRetiredClaimFootprint
 err:=withPinnedNamedSenderReceipt(w,lane,s,"rolling-retired-",id,func(path string,anchor IndependentObjectWitness)error{
  var err error
  out,err=measureNativeRetiredClaim(ctx,path,anchor,maxNodes)
  return err
 })
 return out,err
}

func MeasureSpilloverNativeRetiredClaim(ctx context.Context,p BoundedPlacement,s IndependentWriterSIDs,lane BoundedProducerLane,guid,id string,maxNodes uint64)(NativeRetiredClaimFootprint,error){
 var out NativeRetiredClaimFootprint
 err:=withPinnedNamedSpilloverReceipt(p,s,lane,guid,"rolling-retired-",id,func(path string,anchor IndependentObjectWitness)error{
  var err error
  out,err=measureNativeRetiredClaim(ctx,path,anchor,maxNodes)
  return err
 })
 return out,err
}

// MeasureBoundedNativeFramePool measures only the exact committed native
// generation. An incomplete staging alias prevents any credit.
func MeasureBoundedNativeFramePool(ctx context.Context,w BoundedRootWitness,id string,maxNodes uint64)(ReclamationFootprint,error){
 if ctx==nil||w.Spec.Role!=BoundedSenderPool||len(id)>160||!validReclamationObjectID(id)||strings.HasSuffix(id,".")||maxNodes==0{return ReclamationFootprint{},ErrReclamationProof}
 entries,err:=os.ReadDir(w.Spec.Path)
 if err!=nil{return ReclamationFootprint{},err}
 for _,e:=range entries{
  if strings.EqualFold(e.Name(),".rolling-pool-stage-"+id){return ReclamationFootprint{},ErrReclamationProof}
 }
 return measureAdmittedBoundedRootObject(ctx,w,"rolling-pool-"+id,maxNodes,true)
}

// The closed native namespace separates immutable metadata (including
// an ACK when present) from retired working originals.
func MeasureBoundedNativeClosedClaim(ctx context.Context,w BoundedRootWitness,lane BoundedProducerLane,s IndependentWriterSIDs,id string,maxNodes uint64)(NativeRetiredClaimFootprint,error){
 var out NativeRetiredClaimFootprint
 err:=withPinnedNamedSenderReceipt(w,lane,s,"rolling-closed-",id,func(path string,anchor IndependentObjectWitness)error{
  var err error
  out,err=measureNativeClaim(ctx,path,anchor,maxNodes,true)
  return err
 })
 return out,err
}

func MeasureSpilloverNativeClosedClaim(ctx context.Context,p BoundedPlacement,s IndependentWriterSIDs,lane BoundedProducerLane,guid,id string,maxNodes uint64)(NativeRetiredClaimFootprint,error){
 var out NativeRetiredClaimFootprint
 err:=withPinnedNamedSpilloverReceipt(p,s,lane,guid,"rolling-closed-",id,func(path string,anchor IndependentObjectWitness)error{
  var err error
  out,err=measureNativeClaim(ctx,path,anchor,maxNodes,true)
  return err
 })
 return out,err
}
