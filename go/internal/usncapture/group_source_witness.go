// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package usncapture

import (
 "crypto/sha256"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "reflect"
 "strconv"
)

// The exact whole-envelope digest binds the retained records AND the
// exclusion/classifier evidence which are outside the retained batch digest.
// Only a successful full independent intent read creates these witnesses.
type groupEnvelopeWitness struct{
 name string
 bytes int64
 sha256 [sha256.Size]byte
}
type groupSourceWitness struct{
 anchor Cursor
 intent groupIntent
 files []groupEnvelopeWitness
}

// Verify every byte at commit, without reconstructing the same JSON,
// record validation, distinct work index and exclusion evidence again.
// The source owner and immutable retention rules are unchanged. No file
// is credited or retired by this check.
func(w *groupSourceWitness)verify(dir string,anchor,capture Cursor,intent groupIntent)error{
 if w==nil||w.anchor!=anchor||!reflect.DeepEqual(w.intent,intent)||len(w.files)!=len(intent.Intervals){
  return fmt.Errorf("%w: live source witness differs from group intent",ErrConflict)
 }
 if err:=validateGroupIntent(intent,anchor);err!=nil{return err}
 high,err:=strconv.ParseUint(capture.NextUSN,10,64)
 if err!=nil{return err}
 var total int64
 for i,file:=range w.files{
  id:=intent.Intervals[i]
  end,err:=strconv.ParseUint(id.Next,10,64)
  if err!=nil||end>high||file.name!=segmentNameMust(id.Start)||file.bytes<=0||file.bytes>MaxPublicationGroupBytes-total{
   return fmt.Errorf("%w: live group source bounds changed",ErrCorrupt)
  }
  total+=file.bytes
  if err:=file.verify(filepath.Join(dir,file.name));err!=nil{return err}
 }
 return nil
}
func(w groupEnvelopeWitness)verify(path string)error{
 before,err:=os.Lstat(path)
 if err!=nil{return err}
 if !before.Mode().IsRegular()||before.Size()!=w.bytes{return fmt.Errorf("%w: source envelope size or type changed",ErrCorrupt)}
 f,err:=os.Open(path)
 if err!=nil{return err}
 opened,err:=f.Stat()
 if err!=nil||!os.SameFile(before,opened)||opened.Size()!=w.bytes{
  _=f.Close()
  return fmt.Errorf("%w: source envelope identity changed",ErrCorrupt)
 }
 h:=sha256.New()
 n,readErr:=io.Copy(h,io.LimitReader(f,w.bytes+1))
 after,statErr:=f.Stat()
 if err:=errors.Join(readErr,statErr,f.Close());err!=nil{return err}
 var got [sha256.Size]byte
 copy(got[:],h.Sum(nil))
 if n!=w.bytes||got!=w.sha256||after.Size()!=w.bytes||!after.ModTime().Equal(opened.ModTime()){
  return fmt.Errorf("%w: exact source envelope changed after intent",ErrCorrupt)
 }
 return nil
}
