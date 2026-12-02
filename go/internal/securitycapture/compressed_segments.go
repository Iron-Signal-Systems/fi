// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package securitycapture

import (
 "bytes"
 "compress/gzip"
 "errors"
 "io"
 "os"
 "path/filepath"
)

func encodeStoredSegment(sequence uint64,raw []byte,compress bool)(string,[]byte,error){
 name:=segmentName(sequence)
 if !compress{return name,raw,nil}
 var buf bytes.Buffer
 w,err:=gzip.NewWriterLevel(&buf,gzip.BestSpeed)
 if err!=nil{return "",nil,err}
 if _,err:=w.Write(raw);err!=nil{_ =w.Close();return "",nil,err}
 if err:=w.Close();err!=nil{return "",nil,err}
 if buf.Len()>=len(raw){return name,raw,nil}
 return name+".gz",buf.Bytes(),nil
}

// Decode a single bounded gzip member and require its checksum and EOF.
// The canonical uncompressed JSON, raw source identity and segment digest
// are verified by the same callers as before. Two encodings of a segment
// are never accepted as two different source intervals.
func readStoredSegment(dir string,seq uint64)([]byte,uint64,error){
 path:=filepath.Join(dir,segmentName(seq))
 rawInfo,rawErr:=os.Lstat(path)
 zipInfo,zipErr:=os.Lstat(path+".gz")
 if rawErr!=nil&&!errors.Is(rawErr,os.ErrNotExist){return nil,0,rawErr}
 if zipErr!=nil&&!errors.Is(zipErr,os.ErrNotExist){return nil,0,zipErr}
 if rawErr==nil&&zipErr==nil{return nil,0,ErrCorrupt}
 if rawErr==nil{
  raw,err:=readBounded(path,MaxSegmentBytes)
  if err!=nil{return nil,0,err}
  if uint64(rawInfo.Size())!=uint64(len(raw)){return nil,0,ErrCorrupt}
  return raw,uint64(len(raw)),nil
 }
 if zipErr!=nil{return nil,0,zipErr}
 encoded,err:=readBounded(path+".gz",MaxSegmentBytes)
 if err!=nil{return nil,0,err}
 if uint64(zipInfo.Size())!=uint64(len(encoded)){return nil,0,ErrCorrupt}
 input:=bytes.NewReader(encoded)
 z,err:=gzip.NewReader(input)
 if err!=nil{return nil,0,errors.Join(ErrCorrupt,err)}
 z.Multistream(false)
 raw,err:=io.ReadAll(io.LimitReader(z,MaxSegmentBytes+1))
 closeErr:=z.Close()
 if err:=errors.Join(err,closeErr);err!=nil{return nil,0,errors.Join(ErrCorrupt,err)}
 if len(raw)==0||len(raw)>MaxSegmentBytes||input.Len()!=0{return nil,0,ErrCorrupt}
 return raw,uint64(len(encoded)),nil
}
