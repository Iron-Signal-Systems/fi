// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import (
 "errors"
 "sync"
 "testing"
)

func sessionFixture(t *testing.T)(*StorageAccounting,*AccountingSessions){
 t.Helper()
 a,err:=NewStorageAccounting([]AccountedRoot{
  {ID:"working",VolumeID:"volume-a",LimitBytes:1000,MinFreeBytes:100},
  {ID:"pool",VolumeID:"volume-a",LimitBytes:1000,MinFreeBytes:100},
  {ID:"other",VolumeID:"volume-b",LimitBytes:1000,MinFreeBytes:100},
 },func(string)(uint64,error){return 1100,nil})
 if err!=nil{t.Fatal(err)}
 b,err:=NewAccountingSessions(a,[]AccountingGrant{
  {Principal:"collector",Roots:[]string{"working"}},
  {Principal:"security",Roots:[]string{"working"}},
  {Principal:"sender",Roots:[]string{"pool"}},
  {Principal:"other",Roots:[]string{"other"}},
 })
 if err!=nil{t.Fatal(err)}
 return a,b
}

func mustAccountingSession(t *testing.T,b *AccountingSessions,principal string)*AccountingSession{
 t.Helper()
 s,err:=b.OpenAuthenticated(principal);if err!=nil{t.Fatal(err)}
 return s
}

func TestAccountingSessionRootAndHandleIsolation(t *testing.T){
 a,b:=sessionFixture(t)
 if _,err:=b.OpenAuthenticated("unregistered");!errors.Is(err,ErrAccountingAccess){t.Fatalf("unauthenticated: %v",err)}
 c:=mustAccountingSession(t,b,"collector")
 s:=mustAccountingSession(t,b,"security")
 if _,err:=c.Reserve("pool",1);!errors.Is(err,ErrAccountingAccess){t.Fatalf("peer root: %v",err)}
 id,err:=c.Reserve("working",200);if err!=nil{t.Fatal(err)}
 if err:=s.Finish(id,0);!errors.Is(err,ErrAccountingAccess){t.Fatalf("peer handle: %v",err)}
 if err:=c.Finish(id,75);err!=nil{t.Fatal(err)}
 if err:=c.Finish(id,0);!errors.Is(err,ErrAccountingAccess){t.Fatalf("duplicate: %v",err)}
 if err:=c.Close();err!=nil{t.Fatal(err)}
 if _,err:=c.Reserve("working",1);!errors.Is(err,ErrAccountingSessionClosed){t.Fatalf("closed: %v",err)}
 usage,err:=a.Usage("working");if err!=nil||usage.UsedBytes!=75||usage.ReservedBytes!=0||usage.Poisoned{t.Fatalf("usage: %+v %v",usage,err)}
}

func TestAccountingSessionDisconnectRetainsReservations(t *testing.T){
 a,b:=sessionFixture(t)
 c:=mustAccountingSession(t,b,"collector")
 sender:=mustAccountingSession(t,b,"sender")
 other:=mustAccountingSession(t,b,"other")
 if _,err:=c.Reserve("working",500);err!=nil{t.Fatal(err)}
 if err:=c.Close();!errors.Is(err,ErrStorageAccountingPoisoned){t.Fatalf("dirty close: %v",err)}
 u,err:=a.Usage("working");if err!=nil||u.ReservedBytes!=500||!u.Poisoned{t.Fatalf("refund on disconnect: %+v %v",u,err)}
 if _,err:=sender.Reserve("pool",501);!errors.Is(err,ErrVolumeReserve){t.Fatalf("lost physical reservation: %v",err)}
 peer,err:=sender.Reserve("pool",1);if err!=nil{t.Fatalf("same volume peer blocked: %v",err)}
 if err:=sender.Finish(peer,0);err!=nil{t.Fatal(err)}
 id,err:=other.Reserve("other",100);if err!=nil{t.Fatal(err)}
 if err:=other.Finish(id,100);err!=nil{t.Fatal(err)}
 if err:=other.Close();err!=nil{t.Fatal(err)}
}

func TestAccountingSessionLostSettlementResponse(t *testing.T){
 a,b:=sessionFixture(t)
 c:=mustAccountingSession(t,b,"collector")
 id,err:=c.Reserve("working",100);if err!=nil{t.Fatal(err)}
 if err:=c.Finish(id,80);err!=nil{t.Fatal(err)}
 if err:=c.Abort();!errors.Is(err,ErrStorageAccountingPoisoned){t.Fatalf("abort: %v",err)}
 u,err:=a.Usage("working");if err!=nil||u.UsedBytes!=80||u.ReservedBytes!=0||!u.Poisoned{t.Fatalf("usage: %+v %v",u,err)}
}

func TestAccountingSessionsSharePhysicalAdmission(t *testing.T){
 a,b:=sessionFixture(t)
 c:=mustAccountingSession(t,b,"collector")
 sender:=mustAccountingSession(t,b,"sender")
 var wg sync.WaitGroup
 results:=make(chan error,2)
 for _,x:=range []struct{s *AccountingSession;root string}{{c,"working"},{sender,"pool"}}{
  wg.Add(1)
  go func(s *AccountingSession,root string){defer wg.Done();_,err:=s.Reserve(root,600);results<-err}(x.s,x.root)
 }
 wg.Wait();close(results)
 ok,denied:=0,0
 for err:=range results{if err==nil{ok++}else if errors.Is(err,ErrVolumeReserve){denied++}else{t.Fatal(err)}}
 if ok!=1||denied!=1{t.Fatalf("admission: %d %d",ok,denied)}
 u,err:=a.Usage("pool");if err!=nil||u.VolumeReservedBytes!=600{t.Fatalf("physical usage: %+v %v",u,err)}
 _=c.Abort();_=sender.Abort()
}

func TestTransactionHeadroomIsRoleBoundAndProtectsPhysicalVolume(t *testing.T){
 a,err:=NewStorageAccounting([]AccountedRoot{
  {ID:"working",VolumeID:"volume",LimitBytes:1500,MinFreeBytes:100,UsedBytes:400,TransactionHeadroomBytes:1000},
  {ID:"pool",VolumeID:"volume",LimitBytes:5000,MinFreeBytes:100},
  {ID:"other",VolumeID:"other",LimitBytes:1000,MinFreeBytes:100},
 },func(string)(uint64,error){return 1600,nil})
 if err!=nil{t.Fatal(err)}
 b,err:=NewAccountingSessions(a,[]AccountingGrant{
  {Principal:"producer",Roots:[]string{"working"}},
  {Principal:"sender",Roots:[]string{"working","pool"},TransactionRoots:[]string{"working"}},
  {Principal:"other",Roots:[]string{"other"}},
 })
 if err!=nil{t.Fatal(err)}
 producer:=mustAccountingSession(t,b,"producer")
 sender:=mustAccountingSession(t,b,"sender")
 other:=mustAccountingSession(t,b,"other")
 id,err:=producer.Reserve("working",100);if err!=nil{t.Fatal(err)}
 if _,err:=producer.Reserve("working",1);!errors.Is(err,ErrWorkingCapacity){t.Fatalf("producer consumed headroom: %v",err)}
 if _,err:=sender.Reserve("pool",401);!errors.Is(err,ErrVolumeReserve){t.Fatalf("pool consumed headroom: %v",err)}
 tx,err:=sender.Reserve("working",1000);if err!=nil{t.Fatal(err)}
 if _,err:=sender.Reserve("working",1);!errors.Is(err,ErrWorkingCapacity){t.Fatalf("sender exceeded hard cap: %v",err)}
 if _,err:=other.Reserve("other",1000);err!=nil{t.Fatal("independent volume blocked",err)}
 if err:=sender.Finish(tx,0);err!=nil{t.Fatal(err)}
 if err:=producer.Finish(id,100);err!=nil{t.Fatal(err)}
 u,err:=sender.Usage("working")
 if err!=nil||u.UsedBytes!=500||u.TransactionHeadroomBytes!=1000||u.LimitBytes!=1500{t.Fatalf("usage %+v %v",u,err)}
 if _,err:=NewAccountingSessions(a,[]AccountingGrant{{Principal:"bad",Roots:[]string{"pool"},TransactionRoots:[]string{"working"}}});err==nil{t.Fatal("foreign transaction grant accepted")}
}


func TestSecurityProcessingAllowanceCannotBeConsumedByCaptureOrPeers(t *testing.T){
 a,err:=NewStorageAccounting([]AccountedRoot{
  {ID:"working",VolumeID:"volume",LimitBytes:1500,MinFreeBytes:100,TransactionHeadroomBytes:1000,ProcessingHeadroomBytes:200},
  {ID:"pool",VolumeID:"volume",LimitBytes:5000,MinFreeBytes:100},
 },func(string)(uint64,error){return 10000,nil})
 if err!=nil{t.Fatal(err)}
 b,err:=NewAccountingSessions(a,[]AccountingGrant{
  {Principal:"collector",Roots:[]string{"working"}},
  {Principal:"security",Roots:[]string{"working"},ProcessingRoots:[]string{"working"}},
  {Principal:"sender",Roots:[]string{"working","pool"},TransactionRoots:[]string{"working"}},
 })
 if err!=nil{t.Fatal(err)}
 collector:=mustAccountingSession(t,b,"collector")
 security:=mustAccountingSession(t,b,"security")
 sender:=mustAccountingSession(t,b,"sender")
 id,err:=collector.Reserve("working",300);if err!=nil{t.Fatal(err)}
 if err:=collector.Finish(id,300);err!=nil{t.Fatal(err)}
 if _,err:=security.Reserve("working",1);!errors.Is(err,ErrWorkingCapacity){t.Fatalf("capture consumed processing allowance: %v",err)}
 if _,err:=collector.ReserveProcessing("working",1);!errors.Is(err,ErrAccountingAccess){t.Fatalf("peer used processing allowance: %v",err)}
 id,err=security.ReserveProcessing("working",200);if err!=nil{t.Fatal(err)}
 if _,err:=security.ReserveProcessing("working",1);!errors.Is(err,ErrWorkingCapacity){t.Fatalf("processing consumed sender reserve: %v",err)}
 tx,err:=sender.Reserve("working",1000);if err!=nil{t.Fatal(err)}
 if _,err:=sender.Reserve("working",1);!errors.Is(err,ErrWorkingCapacity){t.Fatalf("hard cap exceeded: %v",err)}
 if err:=security.Finish(id,150);err!=nil{t.Fatal(err)}
 if err:=sender.Finish(tx,0);err!=nil{t.Fatal(err)}
 if err:=a.CreditVerifiedReclamation("working",150);err!=nil{t.Fatal(err)}
 if _,err:=security.ReserveProcessing("working",200);err!=nil{t.Fatal("processing did not resume after reclamation",err)}
}
