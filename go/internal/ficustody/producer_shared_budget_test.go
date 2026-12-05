// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package ficustody

import (
 "context"
 "errors"
 "sync"
 "strings"
 "testing"
)

func TestProducerBudgetConcurrentCrossVolumeReservations(t *testing.T){
 a,err:=NewStorageAccounting([]AccountedRoot{
  {ID:"C",VolumeID:"C",ProducerID:USNProducer,LimitBytes:100,MinFreeBytes:10},
  {ID:"G",VolumeID:"G",ProducerID:USNProducer,LimitBytes:100,MinFreeBytes:10},
 },func(string)(uint64,error){return 1000,nil})
 if err!=nil{t.Fatal(err)}
 var wg sync.WaitGroup
 accepted:=make(chan *StorageReservation,100)
 for n:=0;n<100;n++{
  id:="C";if n%2!=0{id="G"}
  wg.Add(1)
  go func(id string){defer wg.Done();r,err:=a.Reserve(id,id,10);if err==nil{accepted<-r}else if !errors.Is(err,ErrWorkingCapacity){t.Error(err)}}(id)
 }
 wg.Wait();close(accepted)
 if len(accepted)!=10{t.Fatalf("shared cap accepted %d reservations",len(accepted))}
 for r:=range accepted{if err:=r.Finish(0);err!=nil{t.Fatal(err)}}
 r,err:=a.Reserve("G","G",100);if err!=nil{t.Fatal(err)}
 if err:=r.Finish(100);err!=nil{t.Fatal(err)}
 present:=true
 n,err:=a.ReclaimVerifiedObject(context.Background(),"G","object",VerifiedReclamation{
  Inspect:func(context.Context,string,string)(ReclamationFootprint,error){if present{return ReclamationFootprint{Identity:strings.Repeat("a",64),Bytes:100},nil};return ReclamationFootprint{},nil},
  Reclaim:func(context.Context,string,string,ReclamationFootprint)error{present=false;return nil},
 })
 if err!=nil||n!=100{t.Fatalf("verified reclaim %d %v",n,err)}
 r,err=a.Reserve("C","C",100);if err!=nil{t.Fatal("verified credit not reflected in shared budget",err)}
 if err:=r.Finish(0);err!=nil{t.Fatal(err)}
}

func TestProducerBudgetKeepsNativePhysicalReserve(t *testing.T){
 a,err:=NewStorageAccounting([]AccountedRoot{
  {ID:"C",VolumeID:"C",ProducerID:ServerProducer,LimitBytes:100,MinFreeBytes:10},
  {ID:"G",VolumeID:"G",ProducerID:ServerProducer,LimitBytes:100,MinFreeBytes:10},
 },func(id string)(uint64,error){if id=="C"{return 20,nil};return 1000,nil})
 if err!=nil{t.Fatal(err)}
 if _,err:=a.Reserve("C","C",11);!errors.Is(err,ErrVolumeReserve){t.Fatalf("physical reserve bypassed: %v",err)}
 r,err:=a.Reserve("G","G",100);if err!=nil{t.Fatal(err)}
 if err:=r.Finish(0);err!=nil{t.Fatal(err)}
}
