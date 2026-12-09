// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import (
 "github.com/Iron-Signal-Systems/fi/go/internal/filewitness"
 "context"
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

// IndependentSnapshotProof binds the sender-private data/manifest copy to
// one exact original publication. It is NOT an acknowledgement or retirement
// authorization. The source remains untouched, even after successful copy.
type IndependentSnapshotProof struct{
 BatchID,DataSHA256,ManifestSHA256 string
 DataBytes int64
 RecordCount int
}

func openIndependentSnapshotFile(path string)(*os.File,error){
 before,err:=filewitness.Lstat(path)
 if err!=nil{return nil,err}
 if !before.Mode().IsRegular(){return nil,fmt.Errorf("nonregular snapshot input %q",path)}
 f,err:=os.Open(path)
 if err!=nil{return nil,err}
 opened,err:=f.Stat()
 if err!=nil||!os.SameFile(before,opened){
  _=f.Close()
  return nil,fmt.Errorf("snapshot input changed during open: %q",path)
 }
 return f,nil
}

// copyIndependentSnapshotFile creates a new object in the sender-only
// private namespace. Unlike same-volume rename, it inherits the destination
// security policy rather than retaining the producer's security descriptor.
func copyIndependentSnapshotFile(ctx context.Context,src,dst string,maxBytes int64)(string,int64,error){
 if maxBytes<=0{return "",0,errors.New("snapshot byte bound missing")}
 f,err:=openIndependentSnapshotFile(src)
 if err!=nil{return "",0,err}
 defer f.Close()
 out,err:=os.OpenFile(dst,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
 if err!=nil{return "",0,err}
 hash:=sha256.New()
 buffer:=make([]byte,256*1024)
 var total int64
 for {
  if err:=ctx.Err();err!=nil{_ =out.Close();return "",0,err}
  n,readErr:=f.Read(buffer)
  if n>0{
   if int64(n)>maxBytes-total{_ =out.Close();return "",0,errors.New("snapshot source exceeds reviewed byte bound")}
   written,err:=out.Write(buffer[:n])
   if err!=nil||written!=n{_ =out.Close();return "",0,errors.Join(err,io.ErrShortWrite)}
   _,_=hash.Write(buffer[:n]);total+=int64(n)
  }
  if readErr==io.EOF{break}
  if readErr!=nil{_ =out.Close();return "",0,readErr}
 }
 syncErr:=out.Sync()
 closeErr:=out.Close()
 if err:=errors.Join(syncErr,closeErr);err!=nil{return "",0,err}
 return hex.EncodeToString(hash.Sum(nil)),total,nil
}

// SnapshotIndependentPublishedBatch materializes one manifest/data pair in a
// caller-verified, sender-private directory. It never holds a producer lock
// during the copy, rotates the active spool, alters source files or exposes
// an incomplete generation. The activation caller must verify native ACLs
// and record a durable claim intent before moving from this proof to custody
// transfer. A failed copy stays private for explicit recovery.
func SnapshotIndependentPublishedBatch(ctx context.Context,manifestPath,privateDir string)(IndependentSnapshotProof,error){
 if ctx==nil||!filepath.IsAbs(manifestPath)||!filepath.IsAbs(privateDir){
  return IndependentSnapshotProof{},errors.New("snapshot requires exact absolute source and sender-private paths")
 }
 if err:=ctx.Err();err!=nil{return IndependentSnapshotProof{},err}
 name:=filepath.Base(manifestPath)
 if !isPublishedBatchManifestName(name){return IndependentSnapshotProof{},errors.New("not a published FI manifest")}
 sourceDir:=filepath.Dir(manifestPath)
 // Structural separation is not a native ACL/identity proof. Reject
 // same-directory and ancestor/descendant misuse before any write.
 for _,pair:=range [][2]string{{sourceDir,privateDir},{privateDir,sourceDir}}{
  rel,err:=filepath.Rel(pair[0],pair[1])
  if err!=nil{return IndependentSnapshotProof{},err}
  if rel=="."||(!filepath.IsAbs(rel)&&rel!=".."&&!strings.HasPrefix(rel,".."+string(filepath.Separator))){
   return IndependentSnapshotProof{},errors.New("sender snapshot must be outside producer spool")
  }
 }
 info,err:=os.Lstat(privateDir)
 if err!=nil||!info.IsDir()||info.Mode()&os.ModeSymlink!=0{return IndependentSnapshotProof{},errors.New("sender-private snapshot directory not established")}
 // Bound manifest size before parsing, and use the exact manifest bytes
 // as the expected copy identity. The final manifest is copied last.
 const maxManifest=1024*1024
 f,err:=openIndependentSnapshotFile(manifestPath)
 if err!=nil{return IndependentSnapshotProof{},err}
 raw,readErr:=io.ReadAll(io.LimitReader(f,maxManifest+1))
 closeErr:=f.Close()
 if err:=errors.Join(readErr,closeErr);err!=nil{return IndependentSnapshotProof{},err}
 if len(raw)>maxManifest{return IndependentSnapshotProof{},errors.New("snapshot manifest exceeds bound")}
 manifest,err:=spool.DecodeManifest(strings.NewReader(string(raw)))
 if err!=nil{return IndependentSnapshotProof{},err}
 if name!="batch-"+manifest.BatchID+".manifest.json"{return IndependentSnapshotProof{},errors.New("snapshot manifest filename does not bind batch ID")}
 dataSource:=filepath.Join(sourceDir,manifest.DataFile)
 dataDestination:=filepath.Join(privateDir,manifest.DataFile)
 digest,n,err:=copyIndependentSnapshotFile(ctx,dataSource,dataDestination,manifest.DataBytes)
 if err!=nil{return IndependentSnapshotProof{},err}
 if digest!=manifest.DataSHA256||n!=manifest.DataBytes{return IndependentSnapshotProof{},errors.New("snapshot copied data does not match original manifest")}
 manifestDestination:=filepath.Join(privateDir,name)
 copiedHash,copiedBytes,err:=copyIndependentSnapshotFile(ctx,manifestPath,manifestDestination,int64(len(raw)))
 if err!=nil{return IndependentSnapshotProof{},err}
 originalHash:=sha256.Sum256(raw)
 if copiedHash!=hex.EncodeToString(originalHash[:])||copiedBytes!=int64(len(raw)){return IndependentSnapshotProof{},errors.New("original manifest changed during snapshot")}
 verified,err:=spool.VerifyManifest(manifestDestination)
 if err!=nil{return IndependentSnapshotProof{},err}
 if !verified.Verified||verified.Manifest!=manifest{return IndependentSnapshotProof{},errors.New("sender snapshot independent verification failed")}
 return IndependentSnapshotProof{BatchID:manifest.BatchID,DataSHA256:digest,ManifestSHA256:copiedHash,DataBytes:n,RecordCount:manifest.RecordCount},nil
}
