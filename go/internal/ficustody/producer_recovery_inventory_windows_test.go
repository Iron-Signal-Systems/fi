// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import(
 "context"
 "os"
 "path/filepath"
 "testing"

 "golang.org/x/sys/windows"
)

func TestProducerRecoveryPartitionMatchesStartupAndDoesNotWalkPeers(t *testing.T){
 ctx:=context.Background()
 w:=nativeAccountingFixture(t)
 w.Spec.Role=BoundedWorkingRoot
 w.Spec.Drive=w.Spec.Path[:1]
 layout,err:=NewFourProducerWindowsLayout(w.Spec.Path)
 if err!=nil{t.Fatal(err)}
 lane,err:=layout.Producer(SecurityProducer)
 if err!=nil{t.Fatal(err)}
 lane.SenderStage=""
 selected:=ProducerLaneCapacity{Lane:BoundedProducerLane{Drive:w.Spec.Drive,WorkingRoot:w.Spec.Path,Producer:lane},LimitBytes:3000,ProcessingHeadroomBytes:1000}
 files:=map[string]string{
  filepath.Join(lane.State,"security-processing.json"):"123",
  filepath.Join(lane.Release,"release-"+ "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"+".json"):"1234",
  filepath.Join(lane.FrozenRaw,"active-claim","intent.json"):"12",
  filepath.Join(lane.FrozenRaw,"active-claim","snapshot","data"):"12345",
  filepath.Join(lane.Capture,"raw"):"123456",
 }
 for path,data:=range files{
  if err:=os.MkdirAll(filepath.Dir(path),0700);err!=nil{t.Fatal(err)}
  if err:=os.WriteFile(path,[]byte(data),0600);err!=nil{t.Fatal(err)}
 }
 peer:=filepath.Join(w.Spec.Path,"collector")
 if err:=os.Mkdir(peer,0700);err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(filepath.Join(peer,"data"),[]byte("peer"),0600);err!=nil{t.Fatal(err)}
 if err:=os.Link(filepath.Join(peer,"data"),filepath.Join(peer,"alias"));err!=nil{t.Fatal(err)}
 h,root,err:=openIndependentObject(w.Spec.Path,true,false)
 if err!=nil{t.Fatal(err)}
 defer windows.CloseHandle(h)
 m:=producerOccupancy(selected,100)
 if err:=m.measureNativeTree(ctx,lane.Root,root.FinalPath+"\\security",root,true,1);err!=nil{t.Fatal("selected lane measurement touched peer",err)}
 result,err:=accountProducerOccupancy(w,root,selected,m)
 if err!=nil||result.Payload.UsedBytes!=11||result.Continuity==nil||result.Continuity.UsedBytes!=7||result.SenderReceiptBytes!=2||result.Payload.LimitBytes!=3000||result.Payload.ProcessingHeadroomBytes!=1000{t.Fatalf("wrong partition: %+v %v",result,err)}
 // The same hard-link rule remains mandatory within the selected lane.
 if err:=os.Link(filepath.Join(lane.Capture,"raw"),filepath.Join(lane.Capture,"alias"));err!=nil{t.Fatal(err)}
 m=producerOccupancy(selected,100)
 if err:=m.measureNativeTree(ctx,lane.Root,root.FinalPath+"\\security",root,true,1);err==nil{t.Fatal("selected alias accepted")}
}
