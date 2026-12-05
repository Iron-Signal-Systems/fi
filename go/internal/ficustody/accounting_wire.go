// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import (
 "bytes"
 "encoding/binary"
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"
 "sync"
)

const accountingWireVersion=1
const maxAccountingFrame=4096

var ErrAccountingWire=errors.New("FI storage accounting protocol invalid")

type accountingRequest struct{
 Version int
 Op string
 Root string
 ID string
 Bytes uint64
 Lane string `json:",omitempty"`
}
type accountingResponse struct{
 Version int
 Code string
 ID string
 Usage StorageUsage
}

func writeAccountingFrame(w io.Writer,v any)error{
 raw,err:=json.Marshal(v)
 if err!=nil{return err}
 if len(raw)==0||len(raw)>maxAccountingFrame{return ErrAccountingWire}
 var header [4]byte
 binary.LittleEndian.PutUint32(header[:],uint32(len(raw)))
 for _,part:=range [][]byte{header[:],raw}{
  n,err:=w.Write(part)
  if err!=nil{return err}
  if n!=len(part){return io.ErrShortWrite}
 }
 return nil
}
func readAccountingFrame(r io.Reader,v any)error{
 return readAccountingFrameWithIdle(r,v,false)
}

// Only an authenticated session with no outstanding reservation may wait
// indefinitely for the first byte of its next request. The native reader
// still bounds the remaining header and body, and cancellation/disconnect
// still aborts the session. Ordinary readers and all client replies retain
// their original behavior.
func readAccountingFrameWithIdle(r io.Reader,v any,idle bool)error{
 var header [4]byte
 if native,ok:=r.(interface{ReadIdleAccountingHeader([]byte)error});idle&&ok{
  if err:=native.ReadIdleAccountingHeader(header[:]);err!=nil{return err}
 }else if _,err:=io.ReadFull(r,header[:]);err!=nil{return err}
 n:=binary.LittleEndian.Uint32(header[:])
 if n==0||n>maxAccountingFrame{return ErrAccountingWire}
 raw:=make([]byte,int(n))
 if _,err:=io.ReadFull(r,raw);err!=nil{return err}
 if err:=json.Unmarshal(raw,v);err!=nil{return ErrAccountingWire}
 // A canonical frame has no duplicate, unknown or alternate field names,
 // trailing values or ambiguous encodings. Both peers own this protocol.
 canonical,err:=json.Marshal(v)
 if err!=nil||!bytes.Equal(raw,canonical){return ErrAccountingWire}
 return nil
}
func validAccountingID(id string)bool{
 b,err:=hex.DecodeString(id)
 return err==nil&&len(b)==32&&hex.EncodeToString(b)==id
}
func validAccountingRequest(q accountingRequest)bool{
 if q.Version!=accountingWireVersion||len(q.Root)>256{return false}
 if q.Op!="reclaim-pool"&&q.Op!="reclaim-working"&&q.Lane!=""{return false}
 switch q.Op{
 case "reserve","reserve-processing":return q.Root!=""&&q.ID==""&&q.Bytes>0
 case "finish":return q.Root==""&&validAccountingID(q.ID)
 case "usage","poison":return q.Root!=""&&q.ID==""&&q.Bytes==0
 case "reclaim-pool","reclaim-working":return q.Root!=""&&q.Bytes==0&&len(q.Lane)<=80&&validReclamationObjectID(q.Lane)&&len(q.ID)<=160&&validReclamationObjectID(q.ID)
 case "close":return q.Root==""&&q.ID==""&&q.Bytes==0
 default:return false
 }
}
func accountingCode(err error)string{
 switch{
 case err==nil:return "ok"
 case errors.Is(err,ErrStorageAccountingPoisoned):return "poisoned"
 case errors.Is(err,ErrWorkingCapacity):return "capacity"
 case errors.Is(err,ErrVolumeReserve):return "volume-reserve"
 case errors.Is(err,ErrAccountingAccess):return "denied"
 case errors.Is(err,ErrAccountingSessionClosed):return "closed"
 default:return "failed"
 }
}
func accountingRemoteError(code string)error{
 switch code{
 case "ok":return nil
 case "poisoned":return ErrStorageAccountingPoisoned
 case "capacity":return ErrWorkingCapacity
 case "volume-reserve":return ErrVolumeReserve
 case "denied":return ErrAccountingAccess
 case "closed":return ErrAccountingSessionClosed
 case "failed":return errors.New("FI storage authority operation failed")
 default:return ErrAccountingWire
 }
}

// ServeAccountingConnection serves one persistent, authenticated local
// connection. The native listener supplies a token-derived identity, after
// the first request is read (required for named-pipe impersonation). The
// request cannot contain credentials, volume identities or arbitrary credit.
// Native transport must enforce connection limits, cancellation and timeouts.
func ServeAccountingConnection(rw io.ReadWriter,b *AccountingSessions,authenticate func()(string,error))error{
 return ServeAccountingConnectionWithPoolReclamation(rw,b,authenticate,nil)
}

// PoolReclamationHandler is installed by trusted authority code only.
// It must independently authorize the principal, exact pool and lane,
// and verify native custody before removing anything. No byte count is
// accepted from a client or returned as an allocation credit.
type PoolReclamationHandler func(principal,root,lane,generation string)error

func ServeAccountingConnectionWithPoolReclamation(rw io.ReadWriter,b *AccountingSessions,authenticate func()(string,error),reclaim PoolReclamationHandler)error{
 return ServeAccountingConnectionWithReclamation(rw,b,authenticate,reclaim,nil)
}
func ServeAccountingConnectionWithReclamation(rw io.ReadWriter,b *AccountingSessions,authenticate func()(string,error),pool,working PoolReclamationHandler)(retErr error){
 if rw==nil||b==nil||authenticate==nil{return ErrAccountingAccess}
 var session *AccountingSession
 var principal string
 defer func(){if session!=nil{retErr=errors.Join(retErr,session.Abort())}}()
 for{
  var q accountingRequest
  if err:=readAccountingFrameWithIdle(rw,&q,session!=nil&&session.canWaitIdle());err!=nil{return err}
  if !validAccountingRequest(q){return ErrAccountingWire}
  // Named-pipe impersonation identifies the token used for the last
  // read. Do not let a changed client token reuse a prior session.
  caller,err:=authenticate()
  if err!=nil||caller==""{return ErrAccountingAccess}
  if session==nil{
   principal=caller
   session,err=b.OpenAuthenticated(principal)
   if err!=nil{return err}
  }else if caller!=principal{return ErrAccountingAccess}
  reply:=accountingResponse{Version:accountingWireVersion}
  err=nil
  switch q.Op{
  case "reserve":reply.ID,err=session.Reserve(q.Root,q.Bytes)
  case "reserve-processing":reply.ID,err=session.ReserveProcessing(q.Root,q.Bytes)
  case "finish":err=session.Finish(q.ID,q.Bytes)
  case "usage":reply.Usage,err=session.Usage(q.Root)
  case "poison":err=session.Poison(q.Root)
  case "reclaim-pool":err=session.reclaimPool(q.Root,q.Lane,q.ID,principal,pool)
  case "reclaim-working":err=session.reclaimPool(q.Root,q.Lane,q.ID,principal,working)
  case "close":err=session.Close()
  }
  reply.Code=accountingCode(err)
  if err:=writeAccountingFrame(rw,reply);err!=nil{return err}
  if q.Op=="close"{return nil}
 }
}

// AccountingClient owns one authenticated transport for its entire life.
// It never retries an uncertain operation: losing a response must break the
// connection so the authority retains charges and poisons touched volumes.
type AccountingClient struct{
 mu sync.Mutex
 rw io.ReadWriteCloser
 closed bool
}
func NewAccountingClient(rw io.ReadWriteCloser)(*AccountingClient,error){
 if rw==nil{return nil,ErrAccountingWire}
 return &AccountingClient{rw:rw},nil
}
func(c *AccountingClient) call(q accountingRequest)(accountingResponse,error){
 c.mu.Lock()
 defer c.mu.Unlock()
 var out accountingResponse
 if c.closed{return out,ErrAccountingSessionClosed}
 q.Version=accountingWireVersion
 if !validAccountingRequest(q){return out,ErrAccountingWire}
 fail:=func(err error)(accountingResponse,error){
  c.closed=true
  return accountingResponse{},errors.Join(ErrAccountingWire,err,c.rw.Close())
 }
 if err:=writeAccountingFrame(c.rw,q);err!=nil{return fail(err)}
 if err:=readAccountingFrame(c.rw,&out);err!=nil{return fail(err)}
 if out.Version!=accountingWireVersion{return fail(ErrAccountingWire)}
 err:=accountingRemoteError(out.Code)
 if errors.Is(err,ErrAccountingWire){return fail(err)}
 if (q.Op=="reserve"||q.Op=="reserve-processing")&&err==nil{
  if !validAccountingID(out.ID){return fail(ErrAccountingWire)}
 }else if out.ID!=""{return fail(ErrAccountingWire)}
 if (q.Op!="usage"||err!=nil)&&out.Usage!=(StorageUsage{}){return fail(ErrAccountingWire)}
 if q.Op=="close"{
  c.closed=true
  return out,errors.Join(err,c.rw.Close())
 }
 return out,err
}
func(c *AccountingClient) Reserve(root string,n uint64)(string,error){
 r,err:=c.call(accountingRequest{Op:"reserve",Root:root,Bytes:n});return r.ID,err
}
func(c *AccountingClient) ReserveProcessing(root string,n uint64)(string,error){
 r,err:=c.call(accountingRequest{Op:"reserve-processing",Root:root,Bytes:n});return r.ID,err
}
func(c *AccountingClient) Finish(id string,n uint64)error{
 _,err:=c.call(accountingRequest{Op:"finish",ID:id,Bytes:n});return err
}
func(c *AccountingClient) Usage(root string)(StorageUsage,error){
 r,err:=c.call(accountingRequest{Op:"usage",Root:root});return r.Usage,err
}
func(c *AccountingClient) Poison(root string)error{
 _,err:=c.call(accountingRequest{Op:"poison",Root:root});return err
}
func(c *AccountingClient) Close()error{
 _,err:=c.call(accountingRequest{Op:"close"});return err
}

func(c *AccountingClient) ReclaimPool(root,lane,generation string)error{
 _,err:=c.call(accountingRequest{Op:"reclaim-pool",Root:root,Lane:lane,ID:generation})
 return err
}

func(c *AccountingClient) ReclaimWorking(root,lane,generation string)error{
 _,err:=c.call(accountingRequest{Op:"reclaim-working",Root:root,Lane:lane,ID:generation})
 return err
}
