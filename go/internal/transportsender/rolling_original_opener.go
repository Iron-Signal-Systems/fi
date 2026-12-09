// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package transportsender

import (
 "context"
 "errors"
 "io"
 "path/filepath"

 "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

// NewRollingOriginalBatchOpener opens only exact inventory members from an
// already admitted immutable original-artifact directory. The caller owns
// its lifetime and must exclude retirement while the session is active.
// No copies, decompression, persistent allocation or producer enumeration.
// The wire writer verifies both hashes and exact EOF before completing a frame.
func NewRollingOriginalBatchOpener(ctx context.Context,root string,v transportgeneration.BatchInventory)(transportgeneration.RollingOpenBatch,error){
 if ctx==nil||!filepath.IsAbs(root){return nil,errors.New("FI rolling original opener requires absolute admitted root")}
 if _,err:=v.SignatureInput();err!=nil{return nil,err}
 entries:=make(map[string]transportgeneration.BatchInventoryEntry,len(v.Batches))
 for _,b:=range v.Batches{entries[b.BatchID]=b}
 return func(b transportgeneration.BatchInventoryEntry)(io.ReadCloser,io.ReadCloser,error){
  if err:=ctx.Err();err!=nil{return nil,nil,err}
  if expected,ok:=entries[b.BatchID];!ok||expected!=b{return nil,nil,errors.New("FI rolling original not in exact inventory")}
  open:=func(name string,size uint64)(io.ReadCloser,error){
   f,err:=openIndependentSnapshotFile(filepath.Join(root,name))
   if err!=nil{return nil,err}
   info,err:=f.Stat()
   if err!=nil||info.Size()<0||uint64(info.Size())!=size{
    return nil,errors.Join(err,f.Close(),errors.New("FI rolling original size differs"))
   }
   return &rollingContextReader{ctx:ctx,ReadCloser:f},nil
  }
  manifest,err:=open("batch-"+b.BatchID+".manifest.json",b.ManifestBytes)
  if err!=nil{return nil,nil,err}
  data,err:=open("batch-"+b.BatchID+".jsonl",b.DataBytes)
  if err!=nil{return nil,nil,errors.Join(err,manifest.Close())}
  return manifest,data,nil
 },nil
}

type rollingContextReader struct{
 ctx context.Context
 io.ReadCloser
}
func(r *rollingContextReader)Read(p []byte)(int,error){
 if err:=r.ctx.Err();err!=nil{return 0,err}
 return r.ReadCloser.Read(p)
}
