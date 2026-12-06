// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import (
 "crypto/rand"
 "encoding/hex"
 "errors"
 "sync"
)

const maxAccountingSessionReservations=1024

var ErrAccountingAccess=errors.New("FI storage accounting capability denied")
var ErrAccountingSessionClosed=errors.New("FI storage accounting session closed")

// AccountingGrant is constructed by native admission from the installed
// service SID and admitted physical roots. It is never decoded from a
// caller request. Multiple producers can share one root capacity ledger
// without gaining access to one another's evidence or reservation handles.
type AccountingGrant struct{
 Principal string
 Roots []string
 // Trusted native installer grant, never a client request field.
 TransactionRoots []string
 // Separate authenticated operation, never a client-selected arbitrary root.
 ProcessingRoots []string
}

// AccountingSessions is the trusted server-side authorization layer.
// Its caller MUST derive Principal from an authenticated local OS token,
// not a username, PID, or claim in a wire message. One session is owned
// by one authenticated connection; its handles must never be transferable.
type AccountingSessions struct{
 // Protect connection admission and recovery fences only. Never held
 // over a request, physical inventory, or native filesystem mutation.
 mu sync.Mutex
 active map[string]int
 fenced map[string]bool
 accounting *StorageAccounting
 grants map[string]map[string]string
 transactions map[string]map[string]bool
 processing map[string]map[string]bool
}

func NewAccountingSessions(a *StorageAccounting,grants []AccountingGrant)(*AccountingSessions,error){
 if a==nil||len(grants)==0{return nil,ErrAccountingAccess}
 b:=&AccountingSessions{active:map[string]int{},fenced:map[string]bool{},accounting:a,grants:map[string]map[string]string{},transactions:map[string]map[string]bool{},processing:map[string]map[string]bool{}}
 for _,g:=range grants{
  if g.Principal==""||len(g.Roots)==0||b.grants[g.Principal]!=nil{return nil,ErrAccountingAccess}
  allowed:=map[string]string{}
  for _,root:=range g.Roots{
   volume:=a.volumeIDs[root]
   if volume==""||allowed[root]!=""{return nil,ErrAccountingAccess}
   allowed[root]=volume
  }
  tx:=map[string]bool{}
  for _,root:=range g.TransactionRoots{
   if allowed[root]==""||tx[root]{return nil,ErrAccountingAccess}
   tx[root]=true
  }
  process:=map[string]bool{}
  for _,root:=range g.ProcessingRoots{
   if allowed[root]==""||tx[root]||process[root]||a.roots[root].roots[root].processing==0{return nil,ErrAccountingAccess}
   process[root]=true
  }
  b.processing[g.Principal]=process
  b.transactions[g.Principal]=tx
  b.grants[g.Principal]=allowed
 }
 return b,nil
}

type sessionAllocation struct{
 root string
 reservation *StorageReservation
}

type AccountingSession struct{
 mu sync.Mutex
 owner *AccountingSessions
 principal string
 accounting *StorageAccounting
 allowed map[string]string
 transactions map[string]bool
 processing map[string]bool
 pending map[string]sessionAllocation
 touched map[string]bool
 closed bool
}

// OpenAuthenticated is not itself an authentication mechanism. The native
// listener must establish the exact service identity before calling it.
func(b *AccountingSessions) OpenAuthenticated(principal string)(*AccountingSession,error){
 if b==nil||b.grants[principal]==nil{return nil,ErrAccountingAccess}
 b.mu.Lock()
 defer b.mu.Unlock()
 for root:=range b.grants[principal]{
  if b.fenced[root]{return nil,ErrAccountingRecoveryBusy}
 }
 b.active[principal]++
 return &AccountingSession{owner:b,principal:principal,accounting:b.accounting,allowed:b.grants[principal],transactions:b.transactions[principal],processing:b.processing[principal],
  pending:map[string]sessionAllocation{},touched:map[string]bool{}},nil
}

// Reserve binds the request to the installed root's physical volume. No
// volume GUID supplied by a client is accepted. Session synchronization
// covers only bookkeeping and the native free-space probe, never file I/O.
func(s *AccountingSession) Reserve(root string,bytes uint64)(string,error){
 return s.reserve(root,bytes,false)
}
func(s *AccountingSession) ReserveProcessing(root string,bytes uint64)(string,error){
 return s.reserve(root,bytes,true)
}
func(s *AccountingSession) reserve(root string,bytes uint64,processing bool)(string,error){
 s.mu.Lock()
 defer s.mu.Unlock()
 if s.closed{return "",ErrAccountingSessionClosed}
 volume:=s.allowed[root]
 if volume==""||(processing&&!s.processing[root]){return "",ErrAccountingAccess}
 if len(s.pending)>=maxAccountingSessionReservations{return "",ErrWorkingCapacity}
 var random [32]byte
 if _,err:=rand.Read(random[:]);err!=nil{return "",err}
 id:=hex.EncodeToString(random[:])
 if _,exists:=s.pending[id];exists{return "",ErrAccountingAccess}
 reservation,err:=s.accounting.reserveClass(root,volume,bytes,s.transactions[root],processing)
 if err!=nil{return "",err}
 s.pending[id]=sessionAllocation{root:root,reservation:reservation}
 s.touched[root]=true
 return id,nil
}

// Finish accepts only a handle issued on this connection. The trusted
// producer is responsible for measuring its surviving artifacts. Native
// transport must abort on an ambiguous request or response failure.
func(s *AccountingSession) Finish(id string,actualGrowth uint64)error{
 s.mu.Lock()
 defer s.mu.Unlock()
 if s.closed{return ErrAccountingSessionClosed}
 allocation,ok:=s.pending[id]
 if !ok{return ErrAccountingAccess}
 if err:=allocation.reservation.Finish(actualGrowth);err!=nil{return err}
 delete(s.pending,id)
 return nil
}

func(s *AccountingSession) Usage(root string)(StorageUsage,error){
 s.mu.Lock()
 defer s.mu.Unlock()
 if s.closed{return StorageUsage{},ErrAccountingSessionClosed}
 if s.allowed[root]==""{return StorageUsage{},ErrAccountingAccess}
 return s.accounting.Usage(root)
}

// Poison is scoped to an admitted root. It does not refund
// outstanding allocations or confer any ability to reset a ledger.
func(s *AccountingSession) Poison(root string)error{
 s.mu.Lock()
 defer s.mu.Unlock()
 if s.closed{return ErrAccountingSessionClosed}
 if s.allowed[root]==""{return ErrAccountingAccess}
 s.touched[root]=true
 return s.accounting.PoisonRoot(root)
}

// canWaitIdle distinguishes a settled persistent connection from a
// session holding an in-flight allocation. Only the former can wait
// without a request deadline; unexpected disconnect remains fail-closed.
func(s *AccountingSession) canWaitIdle()bool{
 s.mu.Lock()
 defer s.mu.Unlock()
 return !s.closed&&len(s.pending)==0
}

// Close is permitted only after an explicit clean connection shutdown.
// Outstanding reservations imply possible surviving bytes; leave them
// charged and quarantine their roots. Never refund based on disconnection.
func(s *AccountingSession) Close()error{return s.end(false)}

// Abort is required on an unexpected disconnect, malformed exchange or
// uncertain response delivery, including a lost settlement response.
func(s *AccountingSession) Abort()error{return s.end(true)}

func(s *AccountingSession) end(abort bool)error{
 s.mu.Lock()
 defer s.mu.Unlock()
 if s.closed{return nil}
 s.closed=true
 // Detach only AFTER uncertain reservations have been quarantined.
 // A concurrent recovery cannot observe a false quiescent interval.
 defer func(){if s.owner!=nil{s.owner.detach(s.principal)}}()
 roots:=map[string]bool{}
 for _,p:=range s.pending{roots[p.root]=true}
 if abort{for root:=range s.touched{roots[root]=true}}
 var err error
 for root:=range roots{err=errors.Join(err,s.accounting.PoisonRoot(root))}
 // The core ledger retains all unsettled reservation charges. This
 // session cannot resume; a new authority requires exclusive readback.
 s.pending=nil
 return err
}

// No client credit operation is exposed here. Reclamation must enter
// through a separately verified, exactly-once native authority operation;
// accepting an arbitrary byte count from a service would bypass limits.

// reclaimPool marks the admitted root before invoking the server-owned
// policy. It never permits client byte credits. The connection owns
// this session serially, so no mutex is held during filesystem I/O.
func(s *AccountingSession) reclaimPool(root,lane,id,principal string,handler PoolReclamationHandler)error{
 if handler==nil{return ErrAccountingAccess}
 s.mu.Lock()
 if s.closed{s.mu.Unlock();return ErrAccountingSessionClosed}
 if s.allowed[root]==""{s.mu.Unlock();return ErrAccountingAccess}
 s.mu.Unlock()
 // The handler must verify the role and exact installed lane before
 // mutating storage. The core transaction poisons uncertain deletion.
 // A lost response after a successful transaction is conservatively
 // handled like all other uncertain accounting operations.
 err:=handler(principal,root,lane,id)
 if err==nil||errors.Is(err,ErrStorageAccountingPoisoned){
  s.mu.Lock()
  s.touched[root]=true
  s.mu.Unlock()
 }
 return err
}
