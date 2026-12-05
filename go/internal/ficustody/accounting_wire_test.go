// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import (
 "bytes"
 "encoding/binary"
 "errors"
 "io"
 "net"
 "testing"
 "time"
)

func accountingWireFixture(t *testing.T,b *AccountingSessions,principal string)(*AccountingClient,net.Conn,<-chan error){
 t.Helper()
 server,peer:=net.Pipe()
 for _,c:=range []net.Conn{server,peer}{if err:=c.SetDeadline(time.Now().Add(5*time.Second));err!=nil{t.Fatal(err)}}
 done:=make(chan error,1)
 go func(){defer server.Close();done<-ServeAccountingConnection(server,b,func()(string,error){return principal,nil})}()
 t.Cleanup(func(){_ =peer.Close();_ =server.Close()})
 client,err:=NewAccountingClient(peer);if err!=nil{t.Fatal(err)}
 return client,peer,done
}

func TestAccountingWireSession(t *testing.T){
 _,b:=sessionFixture(t)
 c,_,done:=accountingWireFixture(t,b,"collector")
 if _,err:=c.Reserve("pool",20);!errors.Is(err,ErrAccountingAccess){t.Fatalf("peer root: %v",err)}
 id,err:=c.Reserve("working",100);if err!=nil{t.Fatal(err)}
 if err:=c.Finish(id,40);err!=nil{t.Fatal(err)}
 if err:=c.Finish(id,0);!errors.Is(err,ErrAccountingAccess){t.Fatalf("duplicate: %v",err)}
 u,err:=c.Usage("working");if err!=nil||u.UsedBytes!=40||u.ReservedBytes!=0{t.Fatalf("usage: %+v %v",u,err)}
 if err:=c.Close();err!=nil{t.Fatal(err)}
 if err:=<-done;err!=nil{t.Fatal(err)}
}
func TestAccountingWireDisconnect(t *testing.T){
 a,b:=sessionFixture(t)
 c,peer,done:=accountingWireFixture(t,b,"collector")
 if _,err:=c.Reserve("working",100);err!=nil{t.Fatal(err)}
 if err:=peer.Close();err!=nil{t.Fatal(err)}
 if err:=<-done;!errors.Is(err,ErrStorageAccountingPoisoned){t.Fatalf("disconnect: %v",err)}
 u,err:=a.Usage("working");if err!=nil||!u.Poisoned||u.ReservedBytes!=100{t.Fatalf("usage: %+v %v",u,err)}
}
func TestAccountingWireRejectUnauthenticated(t *testing.T){
 a,b:=sessionFixture(t)
 c,_,done:=accountingWireFixture(t,b,"ordinary-process")
 if _,err:=c.Reserve("working",100);err==nil{t.Fatal("unregistered caller admitted")}
 if err:=<-done;!errors.Is(err,ErrAccountingAccess){t.Fatalf("authentication: %v",err)}
 u,err:=a.Usage("working");if err!=nil||u.ReservedBytes!=0||u.Poisoned{t.Fatalf("usage: %+v %v",u,err)}
}
func TestAccountingWireRejectMalformed(t *testing.T){
 for _,raw:=range []string{
  `{"Version":1,"Op":"reserve","Root":"working","ID":"","Bytes":1,"Principal":"collector"}`,
  `{"Version":1,"Op":"reserve","Root":"working","ID":"","Bytes":1,"Bytes":2}`,
 }{
  var b bytes.Buffer
  _=binary.Write(&b,binary.LittleEndian,uint32(len(raw)));b.WriteString(raw)
  var q accountingRequest
  if err:=readAccountingFrame(&b,&q);!errors.Is(err,ErrAccountingWire){t.Fatalf("accepted malformed frame: %v",err)}
 }
 var b bytes.Buffer
 _=binary.Write(&b,binary.LittleEndian,uint32(maxAccountingFrame+1))
 var q accountingRequest
 if err:=readAccountingFrame(&b,&q);!errors.Is(err,ErrAccountingWire){t.Fatalf("oversized: %v",err)}
 if validAccountingRequest(accountingRequest{Version:1,Op:"credit",Root:"working",Bytes:1}){t.Fatal("unverified credit exposed")}
}

func TestAccountingWireRejectsChangedConnectionIdentity(t *testing.T){
 a,b:=sessionFixture(t)
 server,peer:=net.Pipe()
 defer peer.Close()
 defer server.Close()
 for _,c:=range []net.Conn{server,peer}{if err:=c.SetDeadline(time.Now().Add(5*time.Second));err!=nil{t.Fatal(err)}}
 done:=make(chan error,1)
 calls:=0
 go func(){
  defer server.Close()
  done<-ServeAccountingConnection(server,b,func()(string,error){
   calls++
   if calls==1{return "collector",nil}
   return "sender",nil
  })
 }()
 c,err:=NewAccountingClient(peer);if err!=nil{t.Fatal(err)}
 id,err:=c.Reserve("working",100);if err!=nil{t.Fatal(err)}
 if err:=c.Finish(id,0);err==nil{t.Fatal("changed token settled another principal reservation")}
 if err:=<-done;!errors.Is(err,ErrAccountingAccess){t.Fatalf("server: %v",err)}
 u,err:=a.Usage("working")
 if err!=nil||!u.Poisoned||u.ReservedBytes!=100{t.Fatalf("changed token lost reservation: %+v %v",u,err)}
}

func TestAccountingWirePoolReclaimUsesOnlyInstalledHandler(t *testing.T){
 _,b:=sessionFixture(t)
 server,peer:=net.Pipe()
 defer peer.Close()
 defer server.Close()
 for _,c:=range []net.Conn{server,peer}{if err:=c.SetDeadline(time.Now().Add(5*time.Second));err!=nil{t.Fatal(err)}}
 done:=make(chan error,1)
 calls:=0
 go func(){
  defer server.Close()
  done<-ServeAccountingConnectionWithPoolReclamation(server,b,func()(string,error){return "sender",nil},func(principal,root,lane,id string)error{
   calls++
   if principal!="sender"||root!="pool"||lane!="G-usn"||id!="generation-1"{return ErrAccountingAccess}
   return nil
  })
 }()
 c,err:=NewAccountingClient(peer);if err!=nil{t.Fatal(err)}
 if err:=c.ReclaimPool("pool","../peer","generation-1");!errors.Is(err,ErrAccountingWire){t.Fatalf("path: %v",err)}
 if err:=c.ReclaimPool("pool","G-usn","generation-1");err!=nil{t.Fatal(err)}
 if err:=c.ReclaimPool("working","G-usn","generation-1");!errors.Is(err,ErrAccountingAccess){t.Fatalf("wrong root: %v",err)}
 if err:=c.Close();err!=nil{t.Fatal(err)}
 if err:=<-done;err!=nil{t.Fatal(err)}
 if calls!=1{t.Fatalf("handler calls: %d",calls)}
 if validAccountingRequest(accountingRequest{Version:1,Op:"reclaim-pool",Root:"pool",ID:"gen",Lane:"G-usn",Bytes:1}){t.Fatal("arbitrary byte credit accepted")}
}
func TestAccountingWireReclaimDisabledByDefault(t *testing.T){
 _,b:=sessionFixture(t)
 c,_,done:=accountingWireFixture(t,b,"sender")
 if err:=c.ReclaimPool("pool","G-usn","gen");!errors.Is(err,ErrAccountingAccess){t.Fatalf("disabled: %v",err)}
 if err:=c.Close();err!=nil{t.Fatal(err)}
 if err:=<-done;err!=nil{t.Fatal(err)}
}

func TestAccountingWireSeparatesPoolAndWorkingReclamation(t *testing.T){
 _,b:=sessionFixture(t)
 server,peer:=net.Pipe()
 defer peer.Close()
 defer server.Close()
 for _,c:=range []net.Conn{server,peer}{if err:=c.SetDeadline(time.Now().Add(5*time.Second));err!=nil{t.Fatal(err)}}
 done:=make(chan error,1)
 poolCalls,workingCalls:=0,0
 go func(){
  defer server.Close()
  done<-ServeAccountingConnectionWithReclamation(server,b,func()(string,error){return "sender",nil},
   func(principal,root,lane,id string)error{poolCalls++;return nil},
   func(principal,root,lane,id string)error{workingCalls++;return ErrAccountingAccess})
 }()
 c,err:=NewAccountingClient(peer);if err!=nil{t.Fatal(err)}
 if err:=c.ReclaimWorking("pool","G-usn","generation-1");!errors.Is(err,ErrAccountingAccess){t.Fatalf("working scope: %v",err)}
 if err:=c.ReclaimPool("pool","G-usn","generation-1");err!=nil{t.Fatal(err)}
 if err:=c.Close();err!=nil{t.Fatal(err)}
 if err:=<-done;err!=nil{t.Fatal(err)}
 if poolCalls!=1||workingCalls!=1{t.Fatalf("mixed dispatch %d %d",poolCalls,workingCalls)}
 if validAccountingRequest(accountingRequest{Version:1,Op:"reclaim-working",Root:"pool",Lane:"G-usn",ID:"gen",Bytes:1}){t.Fatal("working credit bytes accepted")}
}


// Exercise the actual authenticated wire, not just the ledger methods.
// Repeated saturation and exact authority credits must not leak capacity,
// permit a peer to use processing headroom or reduce the sender reserve.
func TestAccountingWireProcessingSaturationAndRecovery(t *testing.T){
 a,err:=NewStorageAccounting([]AccountedRoot{{ID:"working",VolumeID:"native",LimitBytes:1500,MinFreeBytes:100,TransactionHeadroomBytes:1000,ProcessingHeadroomBytes:200}},func(string)(uint64,error){return 10000,nil})
 if err!=nil{t.Fatal(err)}
 b,err:=NewAccountingSessions(a,[]AccountingGrant{
  {Principal:"security",Roots:[]string{"working"},ProcessingRoots:[]string{"working"}},
  {Principal:"collector",Roots:[]string{"working"}},
  {Principal:"sender",Roots:[]string{"working"},TransactionRoots:[]string{"working"}},
 })
 if err!=nil{t.Fatal(err)}
 security,_,sd:=accountingWireFixture(t,b,"security")
 collector,_,cd:=accountingWireFixture(t,b,"collector")
 sender,_,td:=accountingWireFixture(t,b,"sender")
 if _,err:=collector.ReserveProcessing("working",1);!errors.Is(err,ErrAccountingAccess){t.Fatalf("unauthorized processing: %v",err)}
 for i:=0;i<32;i++{
  raw,err:=security.Reserve("working",300);if err!=nil{t.Fatal(i,err)}
  if err:=security.Finish(raw,300);err!=nil{t.Fatal(err)}
  if _,err:=security.Reserve("working",1);!errors.Is(err,ErrWorkingCapacity){t.Fatal("capture overflow",err)}
  work,err:=security.ReserveProcessing("working",200);if err!=nil{t.Fatal(i,err)}
  if err:=security.Finish(work,200);err!=nil{t.Fatal(err)}
  tx,err:=sender.Reserve("working",1000);if err!=nil{t.Fatal(i,err)}
  if _,err:=sender.Reserve("working",1);!errors.Is(err,ErrWorkingCapacity){t.Fatal("hard cap exceeded",err)}
  if err:=sender.Finish(tx,0);err!=nil{t.Fatal(err)}
  // Simulate the authority after exact native custody/deletion proof.
  if err:=a.CreditVerifiedReclamation("working",500);err!=nil{t.Fatal(err)}
  u,err:=security.Usage("working")
  if err!=nil||u.UsedBytes!=0||u.ReservedBytes!=0||u.VolumeReservedBytes!=0||u.Poisoned{t.Fatalf("cycle %d leaked capacity: %+v %v",i,u,err)}
 }
 for _,pair:=range []struct{c *AccountingClient;done <-chan error}{{security,sd},{collector,cd},{sender,td}}{
  if err:=pair.c.Close();err!=nil{t.Fatal(err)}
  if err:=<-pair.done;err!=nil{t.Fatal(err)}
 }
}

// Instrument the native idle-header capability without a wall-clock sleep.
// The server must never select it before authentication or while a
// reservation is outstanding, and must return to idle after settlement.
type idleHeaderTestConn struct{
 net.Conn
 idleCalls int
}
func(c *idleHeaderTestConn) ReadIdleAccountingHeader(b []byte)error{
 c.idleCalls++
 _,err:=io.ReadFull(c.Conn,b)
 return err
}
func TestAccountingWireSettledSessionWaitsIdle(t *testing.T){
 a,b:=sessionFixture(t)
 server,peer:=net.Pipe()
 defer server.Close()
 defer peer.Close()
 for _,c:=range []net.Conn{server,peer}{if err:=c.SetDeadline(time.Now().Add(5*time.Second));err!=nil{t.Fatal(err)}}
 native:=&idleHeaderTestConn{Conn:server}
 done:=make(chan error,1)
 go func(){done<-ServeAccountingConnection(native,b,func()(string,error){return "collector",nil})}()
 c,err:=NewAccountingClient(peer);if err!=nil{t.Fatal(err)}
 // Reserve is the first request (bounded); finish is also bounded.
 id,err:=c.Reserve("working",100);if err!=nil{t.Fatal(err)}
 if err:=c.Finish(id,40);err!=nil{t.Fatal(err)}
 // Next usage and clean close each start at an idle boundary.
 if _,err:=c.Usage("working");err!=nil{t.Fatal(err)}
 if err:=c.Close();err!=nil{t.Fatal(err)}
 if err:=<-done;err!=nil{t.Fatal(err)}
 if native.idleCalls!=2{t.Fatalf("idle header calls: got %d want 2",native.idleCalls)}
 u,err:=a.Usage("working")
 if err!=nil||u.Poisoned||u.UsedBytes!=40||u.ReservedBytes!=0{t.Fatalf("settled session: %+v %v",u,err)}
}
