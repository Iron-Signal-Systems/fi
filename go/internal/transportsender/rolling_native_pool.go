// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import (
 "bytes"
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"

 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

const nativeFramePoolPrefix = "rolling-pool-"
const nativeFramePoolReceipt = "frames.json"
const nativeFramePoolVersion = "fi-native-frame-pool/1"

type nativeFrameExtent struct {
 Bytes uint64
 SHA256 string
}
type nativeFramePoolIndex struct {
 Version string
 ClaimSHA256 string
 InventorySHA256 string
 Frames []nativeFrameExtent
}

func nativeFrameName(i int)string{return fmt.Sprintf("frame-%08d.bin",i)}

// Reserve a claim-specific conservative bound; the frame writer enforces
// the encoded wire ceiling independently. The total reservation includes
// headers, manifest bytes and the bounded index. Compression expansion
// beyond the chosen bound fails without retiring source originals.
func nativeFrameBudget(b transportgeneration.BatchInventoryEntry,maxWire uint64)(uint64,error){
 if maxWire<4||b.DataBytes==0||b.DataBytes>512<<20||b.ManifestBytes==0||b.ManifestBytes>1<<20{return 0,errors.New("FI native frame bounds invalid")}
 encoded:=b.DataBytes+b.DataBytes/16+(64<<10)
 if encoded>maxWire{encoded=maxWire}
 return encoded+b.ManifestBytes+9+uint64(len(b.BatchID)),nil
}

type nativeFrameLimitWriter struct{
 w io.Writer
 remaining uint64
}
func(w *nativeFrameLimitWriter)Write(p []byte)(int,error){
 if uint64(len(p))>w.remaining{return 0,ErrIndependentPoolCapacity}
 n,err:=w.w.Write(p)
 w.remaining-=uint64(n)
 if err==nil&&n!=len(p){err=io.ErrShortWrite}
 return n,err
}

func readNativeFramePoolIndex(dir string,c IndependentClaim,inv rollingActiveInventory,maxWire uint64)(nativeFramePoolIndex,error){
 return readNativeFrameIndexFile(filepath.Join(dir,nativeFramePoolReceipt),c,inv,maxWire)
}

func readNativeFrameIndexFile(path string,c IndependentClaim,inv rollingActiveInventory,maxWire uint64)(nativeFramePoolIndex,error){
 var out nativeFramePoolIndex
 f,err:=openIndependentSnapshotFile(path)
 if err!=nil{return out,err}
 raw,e:=io.ReadAll(io.LimitReader(f,rollingClosedInventoryMax+1))
 if err:=errors.Join(e,f.Close());err!=nil{return out,err}
 if len(raw)==0||len(raw)>rollingClosedInventoryMax{return out,errors.New("FI native pool index outside bound")}
 if err:=json.Unmarshal(raw,&out);err!=nil{return out,err}
 canonical,err:=json.Marshal(out)
 if err!=nil{return out,err}
 if !bytes.Equal(raw,canonical){return out,errors.New("FI native pool index not canonical")}
 digest,err:=rollingProofDigest(inv.Signed)
 if err!=nil{return out,err}
 if out.Version!=nativeFramePoolVersion||out.ClaimSHA256!=inv.ClaimSHA256||out.InventorySHA256!=digest||len(out.Frames)!=len(c.Members){return out,errors.New("FI native pool index differs from exact inventory")}
 for i,f:=range out.Frames{
  limit,err:=nativeFrameBudget(inv.Signed.Inventory.Batches[i],maxWire)
  if err!=nil{return out,err}
  if f.Bytes==0||f.Bytes>limit||!independentClaimSHA(f.SHA256){return out,errors.New("FI native pool extent invalid")}
 }
 return out,nil
}

// Inspect a committed frame set by exact index and encoded hashes. The
// index was written only after WriteRollingBatchFrame verified original
// hashes and exact EOF, and the entire set was durably published. Native
// ACL/ancestry admission and exclusive claim ownership are mandatory
// caller obligations. No decode or original spool reread is needed.
func verifyNativeFramePool(ctx context.Context,dir string,c IndependentClaim,inv rollingActiveInventory,maxWire uint64)(nativeFramePoolIndex,error){
 var zero nativeFramePoolIndex
 info,err:=os.Lstat(dir)
 if err!=nil{return zero,err}
 if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return zero,errors.New("FI native frame pool not a real directory")}
 idx,err:=readNativeFramePoolIndex(dir,c,inv,maxWire)
 if err!=nil{return zero,err}
 entries,err:=os.ReadDir(dir)
 if err!=nil{return zero,err}
 if len(entries)!=len(idx.Frames)+1{return zero,errors.New("FI native pool frame count differs")}
 for i,extent:=range idx.Frames{
  if err:=ctx.Err();err!=nil{return zero,err}
  path:=filepath.Join(dir,nativeFrameName(i))
  f,err:=openIndependentSnapshotFile(path)
  if err!=nil{return zero,err}
  h:=sha256.New()
  n,e:=io.Copy(h,io.LimitReader(&rollingContextReader{ctx:ctx,ReadCloser:f},int64(extent.Bytes)+1))
  if err:=errors.Join(e,f.Close());err!=nil{return zero,err}
  if uint64(n)!=extent.Bytes||hex.EncodeToString(h.Sum(nil))!=extent.SHA256{return zero,errors.New("FI native pool frame digest differs")}
 }
 return idx,nil
}

// StageRollingNativePool compresses each exact original pair once, directly
// into the native wire frame in the shared pool. Reserve before writing,
// settle all retained growth, publish only a complete indexed frame set.
// Interrupted private staging is charged and fails closed on retry until
// reconciled. No producer retirement, ACK or local byte credit occurs here.
func StageRollingNativePool(ctx context.Context,lane IndependentPoolLane,pool,sourceID string,maxData,maxManifest,maxEnvelope,maxWire uint64,a *IndependentPoolAccounting)(retErr error){
 if ctx==nil||lane.ID==""{return errors.New("FI native pool requires lane and context")}
 if err:=ctx.Err();err!=nil{return err}
 if err:=a.validate();err!=nil{return err}
 for _,p:=range []string{lane.Spool,lane.ClaimRoot}{if err:=verifyIndependentPoolRoots(p,pool);err!=nil{return err}}
 dir,c,err:=loadRollingActiveClaim(lane.Spool,lane.ClaimRoot,sourceID)
 if err!=nil{return err}
 inv,err:=readRollingActiveInventory(dir)
 if err!=nil{return err}
 if err:=validateRollingActiveInventory(c,inv,maxData,maxManifest,maxEnvelope);err!=nil{return err}
 if _,err:=os.Lstat(filepath.Join(dir,rollingDeliveryName));!errors.Is(err,os.ErrNotExist){return errors.New("FI native pool stage requires unacknowledged originals")}
 final:=filepath.Join(pool,nativeFramePoolPrefix+c.GenerationID)
 provisional:=filepath.Join(pool,".rolling-pool-stage-"+c.GenerationID)
 // A completed private set may have survived a crash immediately
 // before its final write-through rename. Its footprint is already
 // charged by the authority's startup inventory or prior settlement.
 // Do not reserve it twice, recompress or remove any partial artifact.
 if _,err:=os.Lstat(provisional);err==nil{
  if _,err:=os.Lstat(final);!errors.Is(err,os.ErrNotExist){return errors.Join(err,errors.New("FI native provisional and final custody conflict"))}
  if _,err:=verifyNativeFramePool(ctx,provisional,c,inv,maxWire);err!=nil{return errors.Join(err,errors.New("FI incomplete native staging requires authority reconciliation"))}
  // Re-sync the complete index and frames before promoting. A crash
  // could have occurred between the last index write and its Sync.
  for i:=range inv.Signed.Inventory.Batches{
   if err:=syncNativeStagedFile(ctx,filepath.Join(provisional,nativeFrameName(i)));err!=nil{return err}
  }
  if err:=syncNativeStagedFile(ctx,filepath.Join(provisional,nativeFramePoolReceipt));err!=nil{return err}
  if err:=ctx.Err();err!=nil{return err}
  return publishGenerationDirectory(provisional,final)
 }else if !errors.Is(err,os.ErrNotExist){return err}
 if _,err:=os.Lstat(final);err==nil{_,err=verifyNativeFramePool(ctx,final,c,inv,maxWire);return err}else if !errors.Is(err,os.ErrNotExist){return err}
 limits:=make([]uint64,len(inv.Signed.Inventory.Batches))
 peak:=uint64(rollingClosedInventoryMax)
 for i,b:=range inv.Signed.Inventory.Batches{
  n,err:=nativeFrameBudget(b,maxWire)
  if err!=nil||n>^uint64(0)-peak{return errors.Join(err,errors.New("FI native frame pool reservation overflow"))}
  limits[i]=n;peak+=n
 }
 finish,err:=a.Reserve(peak)
 if err!=nil{return err}
 if finish==nil{return errors.Join(errors.New("FI native pool missing settlement"),a.Poison())}
 defer func(){
  x,e:=senderPrivateFootprint(provisional)
  y,f:=senderPrivateFootprint(final)
  if e!=nil||f!=nil||x>peak||y>peak-x{retErr=errors.Join(retErr,e,f,errors.New("FI native pool footprint uncertain"),a.Poison());return}
  if err:=finish(x+y);err!=nil{retErr=errors.Join(retErr,err,a.Poison())}
 }()
 if err:=os.Mkdir(provisional,0700);err!=nil{return err}
 digest,err:=rollingProofDigest(inv.Signed)
 if err!=nil{return err}
 idx:=nativeFramePoolIndex{Version:nativeFramePoolVersion,ClaimSHA256:inv.ClaimSHA256,InventorySHA256:digest,Frames:make([]nativeFrameExtent,0,len(limits))}
 open,err:=NewRollingOriginalBatchOpener(ctx,lane.Spool,inv.Signed.Inventory)
 if err!=nil{return err}
 for i,b:=range inv.Signed.Inventory.Batches{
  if err:=ctx.Err();err!=nil{return err}
  manifest,data,err:=open(b)
  if err!=nil{return err}
  f,err:=os.OpenFile(filepath.Join(provisional,nativeFrameName(i)),os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
  if err!=nil{return errors.Join(err,manifest.Close(),data.Close())}
  h:=sha256.New()
  writer:=&nativeFrameLimitWriter{w:io.MultiWriter(f,h),remaining:limits[i]}
  frameErr:=transportgeneration.WriteRollingBatchFrame(writer,b,manifest,data,maxWire)
  if err:=errors.Join(frameErr,manifest.Close(),data.Close(),f.Sync(),f.Close());err!=nil{return err}
  idx.Frames=append(idx.Frames,nativeFrameExtent{Bytes:limits[i]-writer.remaining,SHA256:hex.EncodeToString(h.Sum(nil))})
 }
 raw,err:=json.Marshal(idx)
 if err!=nil||len(raw)==0||len(raw)>rollingClosedInventoryMax{return errors.Join(err,errors.New("FI native frame index exceeds reservation"))}
 f,err:=os.OpenFile(filepath.Join(provisional,nativeFramePoolReceipt),os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
 if err!=nil{return err}
 n,e:=f.Write(raw)
 if e!=nil||n!=len(raw){return errors.Join(e,io.ErrShortWrite,f.Close())}
 if err:=errors.Join(f.Sync(),f.Close());err!=nil{return err}
 if err:=ctx.Err();err!=nil{return err}
 return publishGenerationDirectory(provisional,final)
}

// The caller owns the immutable private staging directory. On Windows
// FlushFileBuffers requires write access, so open the exact verified file
// read/write without truncation and compare identity before syncing.
func syncNativeStagedFile(ctx context.Context,path string)error{
 if err:=ctx.Err();err!=nil{return err}
 before,err:=os.Lstat(path)
 if err!=nil{return err}
 if !before.Mode().IsRegular(){return errors.New("FI native staging sync requires regular file")}
 f,err:=os.OpenFile(path,os.O_RDWR,0)
 if err!=nil{return err}
 info,err:=f.Stat()
 if err!=nil||!os.SameFile(before,info)||before.Size()!=info.Size(){return errors.Join(err,f.Close(),errors.New("FI native staging file identity changed"))}
 return errors.Join(f.Sync(),f.Close())
}
