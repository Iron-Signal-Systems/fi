// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "bytes"
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"
 "os"
 "path/filepath"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "golang.org/x/sys/windows"
)

const custodyRouteVersion="fi-producer-custody-route/1"
// The immutable file route is for bounded evidence objects, not an
// unbounded streaming writer. Archive callers may use up to this ceiling.
const maxRoutedEvidenceBytes=512<<20

type custodyRouteIntent struct{
 Version string
 Key string
 Destination ficustody.CustodyDestination
 SHA256 string
 Bytes uint64
}

type RoutedEvidence struct{
 Destination ficustody.CustodyDestination
 Path string
 SHA256 string
 Bytes uint64
}

func routeFileNames(root,key string)(string,string){
 prefix:=filepath.Join(root,".fi-route-"+key)
 return prefix+".json",prefix+".payload"
}

func routedReadExact(path string,expected []byte)(bool,error){
 i,err:=os.Lstat(path)
 if errors.Is(err,os.ErrNotExist){return false,nil}
 if err!=nil{return false,err}
 if !i.Mode().IsRegular()||i.Size()!=int64(len(expected)){return false,ficustody.ErrReclamationProof}
 f,err:=os.Open(path);if err!=nil{return false,err}
 defer f.Close()
 opened,err:=f.Stat()
 if err!=nil||!os.SameFile(i,opened){return false,errors.Join(err,ficustody.ErrReclamationProof)}
 // Compare in bounded chunks without allocating another archive-sized buffer.
 var buf [64<<10]byte
 for at:=0;at<len(expected);{
  n:=len(expected)-at;if n>len(buf){n=len(buf)}
  if _,err:=io.ReadFull(f,buf[:n]);err!=nil{return false,err}
  if !bytes.Equal(buf[:n],expected[at:at+n]){return false,ficustody.ErrReclamationProof}
  at+=n
 }
 var extra [1]byte
 if n,err:=f.Read(extra[:]);n!=0||err!=io.EOF{return false,ficustody.ErrReclamationProof}
 return true,nil
}

func routedAbsent(path string)error{
 if _,err:=os.Lstat(path);errors.Is(err,os.ErrNotExist){return nil}else if err!=nil{return err}
 return ficustody.ErrReclamationProof
}

// Write a new immutable name through a deterministic provisional name.
// A crash during the write preserves the provisional file and is never
// mistaken for a clean retry. Windows write-through rename is no-replace.
func routedWriteNew(path string,raw []byte)error{
 if err:=routedAbsent(path);err!=nil{return err}
 temp:=path+".open"
 f,err:=os.OpenFile(temp,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
 if err!=nil{return err}
 n,err:=f.Write(raw)
 if err!=nil||n!=len(raw){return errors.Join(err,io.ErrShortWrite,f.Close())}
 if err:=f.Sync();err!=nil{return errors.Join(err,f.Close())}
 if err:=f.Close();err!=nil{return err}
 from,err:=windows.UTF16PtrFromString(temp);if err!=nil{return err}
 to,err:=windows.UTF16PtrFromString(path);if err!=nil{return err}
 if err:=windows.MoveFileEx(from,to,windows.MOVEFILE_WRITE_THROUGH);err!=nil{return err}
 ok,err:=routedReadExact(path,raw)
 if err!=nil||!ok{return errors.Join(err,ficustody.ErrReclamationProof)}
 return routedAbsent(temp)
}

// WriteImmutableEvidence is a durable, route-bound transaction for one
// exact object. The source owner supplies an immutable SHA-256 key
// derived from the original source identity (not an attempt ID).
// The intent itself resides on the selected destination: full working
// storage does not require another working allocation to record spillover.
// No cursor advancement, publication release, deletion or credit occurs here.
// The producer must have exclusive ownership of the source transaction,
// and retain this one routes instance per lane. The caller must not mutate
// payload until return. Restart may resume a clean intent-only object on
// its original destination, never an uncertain provisional write.
func(r *ProducerCustodyRoutes) WriteImmutableEvidence(ctx context.Context,key string,payload []byte)(RoutedEvidence,error){
 return r.writeImmutableEvidence(ctx,key,payload,false)
}

// Archive transfers must consume pool capacity rather than make a second
// retained copy inside the producer's working allowance. Existing intents
// are still authoritative; a working-route conflict is never relocated.
func(r *ProducerCustodyRoutes) writeImmutableEvidence(ctx context.Context,key string,payload []byte,poolOnly bool)(RoutedEvidence,error){
 var zero RoutedEvidence
 if r==nil||r.working==nil||r.spillover==nil||ctx==nil||len(key)!=64||len(payload)==0||len(payload)>maxRoutedEvidenceBytes||
  !filepath.IsAbs(r.workingPath)||!filepath.IsAbs(r.spilloverPath)||r.workingPath==r.spilloverPath{return zero,ficustody.ErrAccountingAccess}
 decoded,err:=hex.DecodeString(key)
 if err!=nil||hex.EncodeToString(decoded)!=key{return zero,ficustody.ErrAccountingAccess}
 lock:=&r.transactionLocks[int(decoded[0])%len(r.transactionLocks)]
 lock.Lock();defer lock.Unlock()
 if err:=ctx.Err();err!=nil{return zero,err}
 sum:=sha256.Sum256(payload)
 digest:=hex.EncodeToString(sum[:])
 type candidate struct{
  destination ficustody.CustodyDestination
  root string
  capacity *RootCapacity
  intentPath,dataPath string
  raw []byte
  intent,data bool
 }
 candidates:=[]candidate{{destination:ficustody.WorkingDestination,root:r.workingPath,capacity:r.working},{destination:ficustody.SpilloverDestination,root:r.spilloverPath,capacity:r.spillover}}
 selected:=-1
 for i:=range candidates{
  c:=&candidates[i]
  c.intentPath,c.dataPath=routeFileNames(c.root,key)
  c.raw,err=json.Marshal(custodyRouteIntent{custodyRouteVersion,key,c.destination,digest,uint64(len(payload))})
  if err!=nil{return zero,err}
  for _,path:=range []string{c.intentPath+".open",c.dataPath+".open"}{
   if err:=routedAbsent(path);err!=nil{return zero,errors.Join(err,c.capacity.Poison())}
  }
  c.intent,err=routedReadExact(c.intentPath,c.raw)
  if err!=nil{return zero,errors.Join(err,c.capacity.Poison())}
  c.data,err=routedReadExact(c.dataPath,payload)
  if err!=nil{return zero,errors.Join(err,c.capacity.Poison())}
  if c.data&&!c.intent{return zero,errors.Join(ficustody.ErrReclamationProof,c.capacity.Poison())}
  if c.intent{
   if selected!=-1{return zero,errors.Join(ficustody.ErrReclamationProof,c.capacity.Poison(),candidates[selected].capacity.Poison())}
   selected=i
  }
 }
 result:=func(c candidate)RoutedEvidence{return RoutedEvidence{c.destination,c.dataPath,digest,uint64(len(payload))}}
 if poolOnly&&selected==0{return zero,errors.Join(ficustody.ErrReclamationProof,candidates[0].capacity.Poison())}
 if selected>=0&&candidates[selected].data{return result(candidates[selected]),nil}
 if err:=ctx.Err();err!=nil{return zero,err}
 var reservation ProducerCustodyReservation
 var charge uint64
 if selected<0{
  // Both destinations use the same fixed-width one-digit destination
  // enum. Never reserve fewer bytes than the selected intent requires.
  if len(candidates[0].raw)!=len(candidates[1].raw){return zero,ficustody.ErrAccountingAccess}
  charge=uint64(len(payload)+len(candidates[0].raw))
  if poolOnly{reservation,err=r.ReserveAt(ficustody.SpilloverDestination,charge)}else{reservation,err=r.Reserve(charge)}
  if err!=nil{return zero,err}
  switch reservation.Destination{
  case ficustody.WorkingDestination:selected=0
  case ficustody.SpilloverDestination:selected=1
  default:return zero,errors.Join(ficustody.ErrAccountingAccess,r.working.Poison(),r.spillover.Poison())
  }
 }else{
  charge=uint64(len(payload))
  reservation,err=r.ReserveAt(candidates[selected].destination,charge)
  if err!=nil{return zero,err}
 }
 c:=candidates[selected]
 fail:=func(e error)(RoutedEvidence,error){return zero,errors.Join(e,ficustody.ErrStorageAccountingPoisoned,reservation.Poison())}
 if reservation.Path!=c.root||reservation.Destination!=c.destination{return fail(ficustody.ErrAccountingAccess)}
 // Finish an admitted file transaction on controlled stop; no new source
 // cursor is implied. An interrupted process leaves the exact route.
 if !c.intent{if err:=routedWriteNew(c.intentPath,c.raw);err!=nil{return fail(err)}}
 if err:=routedWriteNew(c.dataPath,payload);err!=nil{return fail(err)}
 if err:=reservation.Finish(charge);err!=nil{return fail(err)}
 return result(c),nil
}
