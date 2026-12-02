// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

import (
 "bytes"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strings"
)

const IndependentNativeSeedVersion="fi-native-source-seed/independent-1"
const FourProducerNativeSeedVersion="fi-native-source-seed/independent-2"

func independentSeedVersion(versions []string)(string,error){
 if len(versions)==0{return IndependentNativeSeedVersion,nil}
 if len(versions)!=1||(versions[0]!=IndependentNativeSeedVersion&&versions[0]!=FourProducerNativeSeedVersion){
  return "",errors.New("invalid exact independent native seed version")
 }
 return versions[0],nil
}
const IndependentSenderProofName="native-source-attestation.json"
const maxIndependentSenderProofBytes=24<<20
const maxIndependentSenderProofFiles=256

type nativeProofReader func(string,int64)([]byte,error)

func readNativeProofFile(path string,limit int64)([]byte,error){
 info,err:=os.Lstat(path)
 if err!=nil{return nil,err}
 if !info.Mode().IsRegular()||info.Size()<1||info.Size()>limit{return nil,errors.New("FI native proof must be bounded regular file")}
 f,err:=os.Open(path)
 if err!=nil{return nil,err}
 defer f.Close()
 opened,err:=f.Stat()
 if err!=nil||!os.SameFile(info,opened){return nil,errors.New("FI native proof object changed")}
 raw,err:=io.ReadAll(io.LimitReader(f,limit+1))
 if err!=nil{return nil,err}
 if len(raw)==0||int64(len(raw))>limit{return nil,errors.New("FI native proof length exceeded")}
 return raw,nil
}
func readProofCursor(read nativeProofReader,path string)(Cursor,error){
 raw,err:=read(path,1<<20)
 if err!=nil{return Cursor{},err}
 var c Cursor
 if err:=json.Unmarshal(raw,&c);err!=nil{return c,err}
 return c,validateCursor(c)
}

type independentSenderProof struct{
 Version string `json:"version"`
 Files map[string][]byte `json:"files"`
}
const independentSenderProofVersion="fi-independent-source-attestation/1"

func proofRelative(root,path string)(string,error){
 rel,err:=filepath.Rel(root,path)
 if err!=nil||rel=="."||rel==".."||filepath.IsAbs(rel)||strings.HasPrefix(rel,".."+string(filepath.Separator)){
  return "",errors.New("FI native proof path escaped original source")
 }
 return filepath.ToSlash(rel),nil
}

// Validate the copied original envelope using exactly the same rules as the
// private native-source reader. No sender permissions to raw capture or
// mutable cursor state are needed. This is a historical admission proof;
// it cannot assert live cursor progress or permit a batch without release.
func verifyIndependentSenderProof(raw []byte,root,guid,anchorHash string,versions ...string)error{
 version,err:=independentSeedVersion(versions)
 if err!=nil{return err}
 if len(raw)==0||len(raw)>maxIndependentSenderProofBytes||!validCaptureSHA256(anchorHash){
  return errors.New("FI independent sender proof bounds or native anchor missing")
 }
 var proof independentSenderProof
 decoder:=json.NewDecoder(bytes.NewReader(raw));decoder.DisallowUnknownFields()
 if err:=decoder.Decode(&proof);err!=nil{return err}
 var tail any
 if decoder.Decode(&tail)!=io.EOF||proof.Version!=independentSenderProofVersion||len(proof.Files)==0||len(proof.Files)>maxIndependentSenderProofFiles{
  return errors.New("FI independent sender proof envelope invalid")
 }
 canonical,err:=json.Marshal(proof)
 if err!=nil||!bytes.Equal(canonical,raw){return errors.New("FI independent sender proof not canonical")}
 seen:=map[string]bool{}
 err=verifyNativeSenderProof(root,guid,version,anchorHash,func(path string,limit int64)([]byte,error){
  key,err:=proofRelative(root,path)
  if err!=nil{return nil,err}
  value,ok:=proof.Files[key]
  if !ok{return nil,os.ErrNotExist}
  if len(value)==0||int64(len(value))>limit{return nil,errors.New("FI independent proof member exceeds bound")}
  seen[key]=true
  return value,nil
 })
 if err!=nil{return err}
 if len(seen)!=len(proof.Files){return errors.New("FI independent sender proof contains unreviewed members")}
 return nil
}

func VerifyIndependentSenderReady(path,root,guid,anchorHash string,versions ...string)error{
 raw,err:=readNativeProofFile(path,maxIndependentSenderProofBytes)
 if err!=nil{return err}
 // Missing members inside an existing proof are corruption, not a
 // reason to wait indefinitely for an initial bootstrap.
 if err:=verifyIndependentSenderProof(raw,root,guid,anchorHash,versions...);err!=nil{
  return fmt.Errorf("FI independent native attestation invalid: %v",err)
 }
 return nil
}

// Publish only after the USN owner has verified native ACLs, FILE_IDs,
// historical state and live source continuity, and BEFORE worker launch.
// The producer has exclusive write authority; sender is read-only. No
// checkpoint or source cursor is created/advanced by this operation.
func PublishIndependentSenderProof(path,root,guid,anchorHash string,versions ...string)error{
 version,err:=independentSeedVersion(versions)
 if err!=nil{return err}
 if !filepath.IsAbs(path)||!filepath.IsAbs(root)||filepath.Base(path)!=IndependentSenderProofName{
  return errors.New("FI independent sender proof requires exact absolute paths")
 }
 if prior,err:=readNativeProofFile(path,maxIndependentSenderProofBytes);err==nil{
  return verifyIndependentSenderProof(prior,root,guid,anchorHash,version)
 }else if !errors.Is(err,os.ErrNotExist){return err}
 proof:=independentSenderProof{Version:independentSenderProofVersion,Files:map[string][]byte{}}
 total:=0
 err=verifyNativeSenderProof(root,guid,version,anchorHash,func(path string,limit int64)([]byte,error){
  key,err:=proofRelative(root,path)
  if err!=nil{return nil,err}
  if prior,ok:=proof.Files[key];ok{return prior,nil}
  raw,err:=readNativeProofFile(path,limit)
  if err!=nil{return nil,err}
  total+=len(raw)
  if len(proof.Files)>=maxIndependentSenderProofFiles||total>maxIndependentSenderProofBytes/2{
   return nil,errors.New("FI independent attestation member limit exceeded")
  }
  proof.Files[key]=raw
  return raw,nil
 })
 if err!=nil{return err}
 raw,err:=json.Marshal(proof)
 if err!=nil{return err}
 if err:=verifyIndependentSenderProof(raw,root,guid,anchorHash,version);err!=nil{return err}
 f,err:=os.CreateTemp(filepath.Dir(path),".release-open-native-")
 if err!=nil{return err}
 defer os.Remove(f.Name())
 if n,err:=f.Write(raw);err!=nil||n!=len(raw){_ =f.Close();return errors.Join(err,io.ErrShortWrite)}
 if err:=errors.Join(f.Sync(),f.Close());err!=nil{return err}
 if _,err:=os.Lstat(path);!errors.Is(err,os.ErrNotExist){return errors.New("FI independent attestation appeared during publication")}
 if err:=commitRename(f.Name(),path);err!=nil{return err}
 return VerifyIndependentSenderReady(path,root,guid,anchorHash,version)
}
