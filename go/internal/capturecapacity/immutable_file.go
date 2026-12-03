// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package capturecapacity

import(
 "bytes"
 "errors"
 "io"
 "os"
 "path/filepath"
)

// WriteNewFile reserves the exact retained bytes of an immutable file.
// The caller owns the admitted native directory. Never overwrite an
// existing file, accept caller-supplied credit, or retry an uncertain write.
func WriteNewFile(path string,raw []byte,a Authority)error{
 if !a.Valid()||!filepath.IsAbs(path)||len(raw)==0||len(raw)>16<<20{return ErrAuthority}
 if _,err:=os.Lstat(path);!errors.Is(err,os.ErrNotExist){
  if err==nil{return os.ErrExist}
  return err
 }
 n:=uint64(len(raw))
 finish,err:=a.Begin(n)
 if err!=nil{return err}
 f,err:=os.OpenFile(path,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
 if err!=nil{return a.Fail(err)}
 defer f.Close()
 if count,err:=f.Write(raw);err!=nil||count!=len(raw){return a.Fail(errors.Join(err,io.ErrShortWrite))}
 if err:=f.Sync();err!=nil{return a.Fail(err)}
 if err:=f.Close();err!=nil{return a.Fail(err)}
 info,err:=os.Lstat(path)
 if err!=nil||!info.Mode().IsRegular()||info.Size()!=int64(n){return a.Fail(errors.Join(err,ErrAuthority))}
 got,err:=os.ReadFile(path)
 if err!=nil||!bytes.Equal(got,raw){return a.Fail(errors.Join(err,ErrAuthority))}
 if err:=finish(n);err!=nil{return a.Fail(err)}
 return nil
}
