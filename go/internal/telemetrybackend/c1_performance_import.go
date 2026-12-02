//go:build !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Independent read-only C1 application event collection. No SoR SQL access.
package telemetrybackend

import (
 "bufio"
 "bytes"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "syscall"
 "time"
)

const C1EventPrefix = "FI C1 TELEMETRY GENERATION "
const c1CursorName = ".c1-performance.cursor"
const c1ReadLimit = 8 << 20
const c1LineLimit = 128 << 10

type c1LogCursor struct {
 Version int
 Device uint64
 Inode uint64
 Offset int64
 Anchor string
}
type c1EventHeader struct {
 Version string `json:"version"`
 ObservedAt time.Time `json:"observed_at"`
 Revision string `json:"revision"`
 SourceID string `json:"source_id"`
 GenerationID string `json:"generation_id"`
 ReceiptSHA256 string `json:"receipt_sha256"`
 Records int64 `json:"records"`
 IngestNS int64 `json:"ingestion_ns"`
 EndToEndNS int64 `json:"end_to_end_ns"`
 CanonicalAccepted bool `json:"canonical_accepted"`
 IndependentlyVerified bool `json:"independently_verified"`
 Performance json.RawMessage `json:"performance"`
}

func c1EventEntry(host string, body []byte)(Entry,error){
 var h c1EventHeader
 if err:=json.Unmarshal(body,&h);err!=nil{return Entry{},err}
 digest,err:=hex.DecodeString(h.ReceiptSHA256)
 if err!=nil||len(digest)!=32||h.Version!="fi-c1-generation-performance/1"||
   h.ObservedAt.IsZero()||h.SourceID==""||h.GenerationID==""||
   len(h.SourceID)>256||len(h.GenerationID)>256||h.Records<=0||h.IngestNS<=0||
   h.EndToEndNS<h.IngestNS||!h.CanonicalAccepted||!h.IndependentlyVerified||
   len(h.Performance)==0||h.Performance[0]!='{'{
  return Entry{},errors.New("FI telemetry: invalid generation performance observation")
 }
 if h.Revision!="NOT_OBSERVED"{
  rev,e:=hex.DecodeString(h.Revision)
  if e!=nil||len(rev)!=20{return Entry{},errors.New("FI telemetry: invalid C1 revision")}
 }
 // Derive stable identity from the exact event bytes, not sampler clock or
 // process run. Retrying after a crash produces the identical SQL entry_id.
 hash:=sha256.Sum256(body)
 return Entry{Version:1,Host:host,RunID:"c1-performance-"+hex.EncodeToString(hash[:]),
  Sequence:1,Stream:"events",ObservedAt:h.ObservedAt.UTC(),
  Data:map[string]interface{}{"scope":"fi-sor","event":"C1GenerationPerformance",
   "revision":h.Revision,"generation":json.RawMessage(append([]byte(nil),body...))}},nil
}

func c1Anchor(f *os.File, offset int64)(string,error){
 if offset<0{return "",errors.New("FI telemetry: invalid cursor offset")}
 n:=offset;if n>256{n=256}
 b:=make([]byte,int(n))
 if n>0{if _,err:=f.ReadAt(b,offset-n);err!=nil{return "",err}}
 sum:=sha256.Sum256(b)
 return hex.EncodeToString(sum[:]),nil
}

func saveC1Cursor(dir string,c c1LogCursor)error{
 b,err:=json.Marshal(c);if err!=nil{return err}
 f,err:=os.CreateTemp(dir,".tmp-c1-cursor-");if err!=nil{return err}
 defer os.Remove(f.Name())
 if _,err=f.Write(b);err!=nil{f.Close();return err}
 if err=f.Sync();err!=nil{f.Close();return err}
 if err=f.Close();err!=nil{return err}
 if err=os.Rename(f.Name(),filepath.Join(dir,c1CursorName));err!=nil{return err}
 d,err:=os.Open(dir);if err!=nil{return err}
 err=d.Sync();closeErr:=d.Close()
 return errors.Join(err,closeErr)
}

// ImportC1Performance is called by the sole fi-sor sampling process, never
// C1. A partial final line remains unconsumed. Cursor advancement follows
// durable event custody. Rotation/truncation is reported explicitly and
// requires operator reconciliation; no unobserved interval is invented.
func ImportC1Performance(dir,logPath,host string)(int,error){
 if err:=IsSafeSpool(dir);err!=nil{return 0,err}
 if !filepath.IsAbs(logPath)||host==""{return 0,errors.New("FI telemetry: absolute C1 log and host required")}
 lock,err:=os.OpenFile(filepath.Join(dir,".c1-performance.lock"),os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW,0600)
 if err!=nil{return 0,err}
 defer lock.Close()
 if err=syscall.Flock(int(lock.Fd()),syscall.LOCK_EX|syscall.LOCK_NB);err!=nil{return 0,err}
 defer syscall.Flock(int(lock.Fd()),syscall.LOCK_UN)
 f,err:=os.OpenFile(logPath,os.O_RDONLY|syscall.O_NOFOLLOW,0)
 if err!=nil{return 0,err}
 defer f.Close()
 info,err:=f.Stat();if err!=nil{return 0,err}
 stat,ok:=info.Sys().(*syscall.Stat_t)
 if !ok||!info.Mode().IsRegular(){return 0,errors.New("FI telemetry: C1 log is not a regular file")}
 c:=c1LogCursor{Version:1,Device:uint64(stat.Dev),Inode:uint64(stat.Ino)}
 c.Anchor,err=c1Anchor(f,0);if err!=nil{return 0,err}
 cf,err:=os.OpenFile(filepath.Join(dir,c1CursorName),os.O_RDONLY|syscall.O_NOFOLLOW,0)
 if err==nil{
  b,e:=io.ReadAll(io.LimitReader(cf,4097));cf.Close()
  if e!=nil{return 0,e}
  if len(b)>4096||json.Unmarshal(b,&c)!=nil||c.Version!=1||
    c.Device!=uint64(stat.Dev)||c.Inode!=uint64(stat.Ino)||c.Offset<0||c.Offset>info.Size(){
   return 0,errors.New("FI telemetry: C1 log cursor discontinuity; retain cursor and reconcile rotated/truncated log")
  }
  anchor,e:=c1Anchor(f,c.Offset)
  if e!=nil||anchor!=c.Anchor{return 0,errors.New("FI telemetry: C1 log cursor anchor changed; reconcile coverage")}
 }else if !os.IsNotExist(err){return 0,err}
 if _,err=f.Seek(c.Offset,io.SeekStart);err!=nil{return 0,err}
 reader:=bufio.NewReaderSize(f,c1LineLimit)
 start:=c.Offset
 imported:=0
 for c.Offset-start<c1ReadLimit&&imported<128{
  line,e:=reader.ReadSlice('\n')
  if e==io.EOF{break} // do not advance across a partial line
  if e!=nil{return imported,fmt.Errorf("FI telemetry: C1 log line exceeds bound or unreadable: %w",e)}
  if bytes.HasPrefix(line,[]byte(C1EventPrefix)){
   body:=bytes.TrimSuffix(line[len(C1EventPrefix):],[]byte("\n"))
   entry,e:=c1EventEntry(host,body);if e!=nil{return imported,e}
   if _,e=PutIdempotent(dir,entry);e!=nil{return imported,e}
   imported++
  }
  c.Offset+=int64(len(line))
 }
 if c.Offset!=start{
  c.Anchor,err=c1Anchor(f,c.Offset);if err!=nil{return imported,err}
  if err=saveC1Cursor(dir,c);err!=nil{return imported,err}
 }
 return imported,nil
}
