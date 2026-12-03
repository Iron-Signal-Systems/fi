// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package spool

import (
 "bytes"
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strings"
)

// An NTFS same-volume rename can retain the work file's private DACL.
// Independent publication must CREATE the new objects in the admitted
// producer spool, inheriting that directory's published-artifact ACL.
// No WRITE_DAC privilege, peer state access or whole-spool rotation.
func independentCopyPrepared(src,dst string,size int64,digest string)(os.FileInfo,error){
 if size<=0||!validSHA256(digest){return nil,errors.New("invalid independent publication copy identity")}
 verify:=func(path string)(os.FileInfo,error){
  before,err:=os.Lstat(path)
  if err!=nil{return nil,err}
  if !before.Mode().IsRegular()||before.Size()!=size{return nil,errors.New("independent artifact length or type differs")}
  f,err:=os.Open(path)
  if err!=nil{return nil,err}
  opened,err:=f.Stat()
  if err!=nil||!os.SameFile(before,opened){_ =f.Close();return nil,errors.New("independent artifact identity changed")}
  h:=sha256.New()
  n,readErr:=io.Copy(h,io.LimitReader(f,size+1))
  if err:=errors.Join(readErr,f.Close());err!=nil{return nil,err}
  if n!=size||hex.EncodeToString(h.Sum(nil))!=digest{return nil,errors.New("independent artifact digest differs")}
  return opened,nil
 }
 // A final object may survive an interrupted promotion. Do not replace
 // or mutate it; independently prove the exact expected bytes.
 if _,err:=os.Lstat(dst);err==nil{return verify(dst)
 }else if !errors.Is(err,os.ErrNotExist){return nil,err}
 tmp:=dst+".fi-publish-open"
 if _,err:=os.Lstat(tmp);err==nil{
  if prior,e:=verify(tmp);e==nil{return prior,nil}
  // Only discard an incomplete copy after independently proving the
  // original private prepared artifact is intact. The source remains
  // untouched, and the temporary name is never sender-eligible.
  if _,e:=verify(src);e!=nil{return nil,fmt.Errorf("cannot recover provisional copy: %w",e)}
  info,e:=os.Lstat(tmp)
  if e!=nil{return nil,e}
  if !info.Mode().IsRegular(){return nil,errors.New("independent provisional object is not regular")}
  if e:=os.Remove(tmp);e!=nil{return nil,e}
 }else if !errors.Is(err,os.ErrNotExist){return nil,err}
 before,err:=os.Lstat(src)
 if err!=nil{return nil,err}
 if !before.Mode().IsRegular()||before.Size()!=size{return nil,errors.New("private prepared artifact differs from expected size or type")}
 input,err:=os.Open(src)
 if err!=nil{return nil,err}
 defer input.Close()
 opened,err:=input.Stat()
 if err!=nil||!os.SameFile(before,opened){return nil,errors.New("private prepared artifact changed")}
 out,err:=os.OpenFile(tmp,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
 if err!=nil{return nil,err}
 h:=sha256.New()
 n,copyErr:=io.Copy(io.MultiWriter(out,h),io.LimitReader(input,size+1))
 if copyErr!=nil||n!=size||hex.EncodeToString(h.Sum(nil))!=digest{
  return nil,errors.Join(copyErr,out.Close(),errors.New("independent publication copy did not conserve bytes"))
 }
 created,statErr:=out.Stat()
 if err:=errors.Join(statErr,out.Sync(),out.Close());err!=nil{return nil,err}
 // NTFS can defer last-write metadata until the last writer closes.
 // Capture the post-close identity for the later namespace promotion.
 info,err:=os.Lstat(tmp)
 if err!=nil{return nil,err}
 if !info.Mode().IsRegular()||!os.SameFile(created,info)||info.Size()!=size{return nil,errors.New("independent publication copy changed after close")}
 return info,nil
}

func independentPromoteCopy(dst string,proof os.FileInfo)error{
 if proof==nil{return errors.New("independent publication copy witness missing")}
 current,err:=os.Lstat(dst)
 if errors.Is(err,os.ErrNotExist){
  tmp:=dst+".fi-publish-open"
  info,err:=os.Lstat(tmp)
  if err!=nil{return err}
  if !info.Mode().IsRegular()||!os.SameFile(proof,info)||proof.Size()!=info.Size()||!proof.ModTime().Equal(info.ModTime()){
   return errors.New("independent provisional copy changed before promotion")
  }
  return durableRename(tmp,dst)
 }
 if err!=nil{return err}
 if !current.Mode().IsRegular()||!os.SameFile(proof,current)||proof.Size()!=current.Size()||!proof.ModTime().Equal(current.ModTime()){
  return errors.New("independent final artifact differs from verified copy")
 }
 return nil
}

// Publish immutable bytes under the local namespace lock, but perform
// all data copy and digest verification OUTSIDE that lock. The manifest
// is promoted last. The private originals survive until both final files
// exist; a crash before checkpoint release cannot expose a sender claim.
func publishIndependentPreparedPair(dir,workData,workManifest string,expected Manifest)(string,string,string,error){
 if err:=validateManifest(expected);err!=nil{return "","","",err}
 dataPath:=filepath.Join(dir,expected.DataFile)
 manifestPath:=filepath.Join(dir,"batch-"+expected.BatchID+".manifest.json")
 // The private manifest is the durable preparation authority. Even if
 // data was cleaned after promotion, the manifest is removed LAST.
 info,err:=os.Lstat(workManifest)
 if err!=nil{return "","","",err}
 if !info.Mode().IsRegular()||info.Size()<=0||info.Size()>1<<20{return "","","",errors.New("invalid independent prepared manifest")}
 raw,err:=os.ReadFile(workManifest)
 if err!=nil{return "","","",err}
 actual,err:=DecodeManifest(bytes.NewReader(raw))
 if err!=nil||actual!=expected{return "","","",errors.New("independent prepared manifest changed")}
 sum:=sha256.Sum256(raw);digest:=hex.EncodeToString(sum[:])
 dataProof,err:=independentCopyPrepared(workData,dataPath,expected.DataBytes,expected.DataSHA256)
 if err!=nil{return "","","",err}
 manifestProof,err:=independentCopyPrepared(workManifest,manifestPath,int64(len(raw)),digest)
 if err!=nil{return "","","",err}
 guard,err:=AcquirePublishBoundary(dir)
 if err!=nil{return "","","",err}
 err=func()error{
  if err:=independentPromoteCopy(dataPath,dataProof);err!=nil{return err}
  return independentPromoteCopy(manifestPath,manifestProof)
 }()
 if err:=errors.Join(err,guard.Close());err!=nil{return "","","",err}
 // No release may be published until this returns. A crash during
 // cleanup leaves the prepared manifest for exact read-only recovery.
 for _,p:=range []string{workData,workManifest}{
  if err:=os.Remove(p);err!=nil&&!errors.Is(err,os.ErrNotExist){return "","","",err}
 }
 return dataPath,manifestPath,digest,nil
}

// Recovery of independent publication never invokes the legacy shared
// spool rotation or its orphan-data quarantine. Sender retirement may
// legitimately be between manifest and data removal. We only reconcile
// completed private prepared pairs from this producer's own work root.
func recoverIndependentPreparedPairs(spoolDir string)(int,error){
 return recoverIndependentPreparedPairsAccounted(spoolDir,nil)
}
func recoverIndependentPreparedPairsAccounted(spoolDir string,capacity *BatchCapacityAuthority)(int,error){
 physical,err:=PhysicalSpoolDir(spoolDir)
 if err!=nil{return 0,err}
 work,err:=CollectorWorkDir(spoolDir)
 if err!=nil{return 0,err}
 entries,err:=os.ReadDir(work)
 if err!=nil{return 0,err}
 recovered:=0
 for _,e:=range entries{
  if !strings.HasPrefix(e.Name(),"batch-")||!strings.HasSuffix(e.Name(),".manifest.json"){continue}
  if !e.Type().IsRegular(){return recovered,errors.New("independent prepared manifest not regular")}
  p:=filepath.Join(work,e.Name())
  m,err:=readPreparedPublicationManifest(p)
  if err!=nil{return recovered,err}
  if e.Name()!="batch-"+m.BatchID+".manifest.json"{return recovered,errors.New("independent work manifest name differs from batch identity")}
  if err:=recoverIndependentPreparedPair(physical,work,p,m,capacity);err!=nil{return recovered,err}
  recovered++
 }
 return recovered,nil
}

// Existing prepared bytes are already charged by exclusive authority
// startup inventory. Reserve transient duplicate publication before any
// copy, and settle only positive retained growth. Do not grant a credit
// for old precharged bytes until the trusted reclamation path proves it.
func recoverIndependentPreparedPair(physical,work,manifestPath string,m Manifest,capacity *BatchCapacityAuthority)error{
 publish:=func()error{
  _,_,_,err:=publishIndependentPreparedPair(physical,filepath.Join(work,m.DataFile),manifestPath,m)
  return err
 }
 if capacity==nil{return publish()}
 fail:=func(err error)error{return errors.Join(ErrBatchCapacityAuthority,err,capacity.Poison())}
 before,err:=replayBatchFootprint(physical,work,m)
 if err!=nil{return fail(err)}
 peak,err:=batchPeakBytes(uint64(m.DataBytes))
 if err!=nil{return fail(err)}
 finish,err:=capacity.Reserve(peak)
 if err!=nil{return err}
 if finish==nil{return fail(errors.New("FI recovery reservation missing settlement"))}
 if err:=publish();err!=nil{return fail(err)}
 after,err:=replayBatchFootprint(physical,work,m)
 if err!=nil{return fail(err)}
 var growth uint64
 if after>before{growth=after-before}
 if growth>peak{return fail(ErrBatchCapacityAuthority)}
 if err:=finish(growth);err!=nil{return fail(err)}
 return nil
}
