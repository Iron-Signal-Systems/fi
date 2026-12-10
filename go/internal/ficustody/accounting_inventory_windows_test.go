// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
 "context"
 "os"
 "path/filepath"
 "testing"
 "strings"
 "golang.org/x/sys/windows"
)

func nativeAccountingFixture(t *testing.T)BoundedRootWitness{
 t.Helper()
 root:=t.TempDir()
 // Hosted Windows runners may expose TEMP through an 8.3 alias.
 // Resolve the actual DOS long path by handle; production still rejects
 // noncanonical aliases supplied in configuration.
 h,_,err:=openIndependentObject(root,true,false)
 if err!=nil{t.Fatal(err)}
 buf:=make([]uint16,32768)
 n,err:=windows.GetFinalPathNameByHandle(h,&buf[0],uint32(len(buf)),0)
 _=windows.CloseHandle(h)
 if err!=nil||n==0||n>=uint32(len(buf)){t.Fatalf("canonical fixture path: %d %v",n,err)}
 root=strings.TrimPrefix(windows.UTF16ToString(buf[:n]),`\\?\`)
 w,_,guid,err:=openBoundedRoot(root)
 if err!=nil{t.Fatal(err)}
 return BoundedRootWitness{Spec:BoundedRootSpec{Path:root,MaxBytes:10000,MinFreeBytes:1},Identity:w,VolumeGUID:guid}
}
func TestNativeAccountingOccupancyAndObjectIdentity(t *testing.T){
 ctx:=context.Background()
 w:=nativeAccountingFixture(t)
 child:=filepath.Join(w.Spec.Path,"batch-1")
 if err:=os.Mkdir(child,0700);err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(filepath.Join(child,"data"),[]byte("abc"),0600);err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(filepath.Join(w.Spec.Path,"metadata"),[]byte("12345"),0600);err!=nil{t.Fatal(err)}
 roots,err:=MeasureBoundedRootInventory(ctx,[]BoundedRootWitness{w},100)
 if err!=nil||len(roots)!=1||roots[0].UsedBytes!=8{t.Fatalf("inventory: %+v %v",roots,err)}
 f,err:=MeasureBoundedReclamationObject(ctx,w,"batch-1",100)
 if err!=nil||f.Bytes!=3||len(f.Identity)!=64{t.Fatalf("footprint: %+v %v",f,err)}
 again,err:=MeasureBoundedReclamationObject(ctx,w,"batch-1",100)
 if err!=nil||again!=f{t.Fatalf("stable footprint: %+v %v",again,err)}
 if _,err:=MeasureBoundedReclamationObject(ctx,w,"../peer",100);err==nil{t.Fatal("escaped root")}
 if _,err:=MeasureBoundedRootInventory(ctx,[]BoundedRootWitness{w},1);err==nil{t.Fatal("inventory bound ignored")}
 if err:=os.RemoveAll(child);err!=nil{t.Fatal(err)}
 absent,err:=MeasureBoundedReclamationObject(ctx,w,"batch-1",100)
 if err!=nil||absent!=(ReclamationFootprint{}){t.Fatalf("absent: %+v %v",absent,err)}
 if _,err:=NativeVolumeFreeBytes(w.VolumeGUID);err!=nil{t.Fatal(err)}
}
func TestNativeAccountingRejectsAliasAndChangedRoot(t *testing.T){
 ctx:=context.Background()
 w:=nativeAccountingFixture(t)
 path:=filepath.Join(w.Spec.Path,"data")
 if err:=os.WriteFile(path,[]byte("x"),0600);err!=nil{t.Fatal(err)}
 bad:=w;bad.Identity.FileIndex++
 if _,err:=MeasureBoundedRootInventory(ctx,[]BoundedRootWitness{bad},100);err==nil{t.Fatal("changed root admitted")}
 if err:=os.Link(path,filepath.Join(w.Spec.Path,"alias"));err!=nil{t.Fatal(err)}
 if _,err:=MeasureBoundedRootInventory(ctx,[]BoundedRootWitness{w},100);err==nil{t.Fatal("hard link admitted")}
 if _,err:=NativeVolumeFreeBytes("C:\\");err==nil{t.Fatal("drive alias admitted")}
}

func TestBoundedNativePoolReclamationMeasuresActiveAndDelivered(t *testing.T){
 ctx:=context.Background()
 w:=nativeAccountingFixture(t)
 w.Spec.Role=BoundedSenderPool
 active:=filepath.Join(w.Spec.Path,"generation-test")
 delivered:=filepath.Join(w.Spec.Path,".pool-delivered-test")
 if err:=os.Mkdir(active,0700);err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(filepath.Join(active,"payload.figz"),[]byte("abc"),0600);err!=nil{t.Fatal(err)}
 f,err:=MeasureBoundedPoolGeneration(ctx,w,"test",100)
 if err!=nil||f.Active.Bytes!=3||f.Active.Identity==""||f.Delivered!=(ReclamationFootprint{}){t.Fatalf("active: %+v %v",f,err)}
 if err:=os.Mkdir(delivered,0700);err!=nil{t.Fatal(err)}
 if _,err:=MeasureBoundedPoolGeneration(ctx,w,"test",100);err==nil{t.Fatal("simultaneous aliases admitted")}
 if err:=os.Remove(delivered);err!=nil{t.Fatal(err)}
 if err:=os.Rename(active,delivered);err!=nil{t.Fatal(err)}
 f,err=MeasureBoundedPoolGeneration(ctx,w,"test",100)
 if err!=nil||f.Delivered.Bytes!=3||f.Delivered.Identity==""||f.Active!=(ReclamationFootprint{}){t.Fatalf("delivered: %+v %v",f,err)}
 if err:=os.Remove(filepath.Join(delivered,"payload.figz"));err!=nil{t.Fatal(err)}
 f,err=MeasureBoundedPoolGeneration(ctx,w,"test",100)
 if err!=nil||f.Delivered.Bytes!=0||f.Delivered.Identity==""{t.Fatalf("empty tombstone conflated with absence: %+v %v",f,err)}
 if err:=os.Remove(delivered);err!=nil{t.Fatal(err)}
 f,err=MeasureBoundedPoolGeneration(ctx,w,"test",100)
 if err!=nil||f!=(BoundedPoolGenerationFootprint{}){t.Fatalf("absent: %+v %v",f,err)}
 stage:=filepath.Join(w.Spec.Path,".pool-stage-test-incomplete")
 if err:=os.Mkdir(stage,0700);err!=nil{t.Fatal(err)}
 if _,err:=MeasureBoundedPoolGeneration(ctx,w,"test",100);err==nil{t.Fatal("uncommitted stage ignored")}
 if _,err:=MeasureBoundedPoolGeneration(ctx,w,"../peer",100);err==nil{t.Fatal("unsafe object admitted")}
}


func TestStartupOccupancyOmitsOnlyUnusedNamespaceDigest(t *testing.T){
 ctx:=context.Background()
 w:=nativeAccountingFixture(t)
 if err:=os.Mkdir(filepath.Join(w.Spec.Path,"child"),0700);err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(filepath.Join(w.Spec.Path,"child","data"),[]byte("1234"),0600);err!=nil{t.Fatal(err)}
 full,err:=measureAdmittedBoundedRoot(ctx,w,"",100)
 if err!=nil||full.Bytes!=4||len(full.Identity)!=64{t.Fatalf("full footprint: %+v %v",full,err)}
 occupancy,err:=measureAdmittedBoundedRootMode(ctx,w,"",100,false,false)
 if err!=nil||occupancy.Bytes!=full.Bytes||occupancy.Identity!=""{t.Fatalf("occupancy: %+v %v",occupancy,err)}
 if _,err:=measureAdmittedBoundedRootMode(ctx,w,"child",100,false,false);err==nil{t.Fatal("digest-free reclamation allowed")}
 if _,err:=measureAdmittedBoundedRootMode(ctx,w,"",1,false,false);err==nil{t.Fatal("inventory node bound ignored")}
 bad:=w;bad.Identity.FileIndex++
 if _,err:=measureAdmittedBoundedRootMode(ctx,bad,"",100,false,false);err==nil{t.Fatal("changed root admitted")}
}

func TestNativeFramePoolFootprint(t *testing.T){
 ctx:=context.Background()
 w:=nativeAccountingFixture(t)
 w.Spec.Role=BoundedSenderPool
 dir:=filepath.Join(w.Spec.Path,"rolling-pool-test")
 if err:=os.Mkdir(dir,0700);err!=nil{t.Fatal(err)}
 for name,data:=range map[string]string{"frames.json":"index","frame-00000000.bin":"abc"}{
  if err:=os.WriteFile(filepath.Join(dir,name),[]byte(data),0600);err!=nil{t.Fatal(err)}
 }
 f,err:=MeasureBoundedNativeFramePool(ctx,w,"test",100)
 if err!=nil||f.Bytes!=8||f.Identity==""{t.Fatal("footprint",f,err)}
 stage:=filepath.Join(w.Spec.Path,".rolling-pool-stage-test")
 if err:=os.Mkdir(stage,0700);err!=nil{t.Fatal(err)}
 if _,err:=MeasureBoundedNativeFramePool(ctx,w,"test",100);err==nil{t.Fatal("uncommitted alias accepted")}
 if err:=os.Remove(stage);err!=nil{t.Fatal(err)}
 if err:=os.RemoveAll(dir);err!=nil{t.Fatal(err)}
 f,err=MeasureBoundedNativeFramePool(ctx,w,"test",100)
 if err!=nil||f!=(ReclamationFootprint{}){t.Fatal("absent",f,err)}
}

func TestNativeClosedClaimSeparatesReceiptAndPayload(t *testing.T){
 ctx:=context.Background()
 w:=nativeAccountingFixture(t)
 h,anchor,err:=openIndependentObject(w.Spec.Path,true,false)
 if err!=nil{t.Fatal(err)}
 defer windows.CloseHandle(h)
 for _,name:=range []string{"intent.json","rolling-active-inventory.json","rolling-pool-handoff.json"}{
  if err:=os.WriteFile(filepath.Join(w.Spec.Path,name),[]byte("proof"),0600);err!=nil{t.Fatal(err)}
 }
 dir:=filepath.Join(w.Spec.Path,"retired-source")
 if err:=os.Mkdir(dir,0700);err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(filepath.Join(dir,"batch-1.jsonl"),[]byte("data"),0600);err!=nil{t.Fatal(err)}
 before,err:=measureNativeClaim(ctx,w.Spec.Path,anchor,100,true)
 if err!=nil||before.Receipts.Bytes!=15||before.Payload.Bytes!=4{t.Fatal("offline",before,err)}
 if err:=os.RemoveAll(dir);err!=nil{t.Fatal(err)}
 after,err:=measureNativeClaim(ctx,w.Spec.Path,anchor,100,true)
 if err!=nil||after.Receipts!=before.Receipts||after.Payload!=(ReclamationFootprint{}){t.Fatal("retained receipts",after,err)}
 if err:=os.WriteFile(filepath.Join(w.Spec.Path,"rolling-acknowledgement.json"),[]byte("ack"),0600);err!=nil{t.Fatal(err)}
 ack,err:=measureNativeClaim(ctx,w.Spec.Path,anchor,100,true)
 if err!=nil||ack.Receipts.Bytes!=18||ack.Receipts==after.Receipts{t.Fatal("ACK metadata",ack,err)}
 if _,err:=measureNativeClaim(ctx,w.Spec.Path,anchor,100,false);err==nil{t.Fatal("offline handoff accepted as direct retirement")}
}
