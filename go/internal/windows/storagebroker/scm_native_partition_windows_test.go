// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "context"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "golang.org/x/sys/windows"
)

type scmNativePartition struct {
 placement ficustody.BoundedPlacement
 witness ficustody.BoundedRootWitness
 writers ficustody.IndependentWriterSIDs
 policies ficustody.ProducerCapacityPolicies
 target,peer ficustody.AccountedRoot
 file string
}

func setSCMFixtureACL(path,raw string) error {
 sd,err:=windows.SecurityDescriptorFromString(raw)
 if err!=nil{return err}
 owner,_,err:=sd.Owner()
 if err!=nil{return err}
 dacl,_,err:=sd.DACL()
 if err!=nil{return err}
 return windows.SetNamedSecurityInfo(path,windows.SE_FILE_OBJECT,
  windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
  owner,nil,dacl,nil)
}

func prepareSCMNativePartition(t *testing.T,ctx context.Context) scmNativePartition {
 t.Helper()
 var out scmNativePartition
 base:=t.TempDir()
 p,err:=windows.UTF16PtrFromString(base)
 if err!=nil{t.Fatal(err)}
 h,err:=windows.CreateFile(p,windows.FILE_READ_ATTRIBUTES,windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,nil,windows.OPEN_EXISTING,windows.FILE_FLAG_BACKUP_SEMANTICS,0)
 if err!=nil{t.Fatal(err)}
 buf:=make([]uint16,32768)
 n,err:=windows.GetFinalPathNameByHandle(h,&buf[0],uint32(len(buf)),0)
 _=windows.CloseHandle(h)
 if err!=nil||n==0||n>=uint32(len(buf)){t.Fatalf("canonical fixture path: %d %v",n,err)}
 base=strings.TrimPrefix(windows.UTF16ToString(buf[:n]),"\\\\?\\")
 base=strings.ToUpper(base[:1])+base[1:]
 root:=filepath.Join(base,"working")
 pool:=filepath.Join(base,"pool")
 drive:=base[:1]
 work:=ficustody.BoundedRootSpec{Role:ficustody.BoundedWorkingRoot,Drive:drive,Path:root,MaxBytes:4096,MinFreeBytes:1}
 sender:=ficustody.BoundedRootSpec{Role:ficustody.BoundedSenderPool,Drive:drive,Path:pool,MaxBytes:4096,MinFreeBytes:1}
 out.placement,err=ficustody.PlanBoundedPlacement(root,[]ficustody.BoundedRootSpec{work},sender,[]string{drive},[]string{drive})
 if err!=nil{t.Fatal(err)}
 lane,err:=out.placement.Lane(drive,ficustody.USNProducer)
 if err!=nil{t.Fatal(err)}
 // Synthetic account SIDs define the ACL shape; the real service SID
 // is separately resolved for named-pipe authentication.
 out.writers=ficustody.IndependentWriterSIDs{
  Server:"S-1-5-21-111111111-222222222-333333333-1001",
  Governed:"S-1-5-21-111111111-222222222-333333333-1002",
  USN:"S-1-5-21-111111111-222222222-333333333-1003",
  Sender:"S-1-5-21-111111111-222222222-333333333-1004",
  Security:"S-1-5-21-111111111-222222222-333333333-1005",
 }
 for _,dir:=range []string{lane.Producer.Work,pool}{
  if err:=os.MkdirAll(dir,0700);err!=nil{t.Fatal(err)}
 }
 // The LocalSystem fixture can write the disposable leaf, but its
 // root and producer parent retain exact production ACL definitions.
 const writable="O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)"
 t.Cleanup(func(){
  for _,path:=range []string{root,lane.Producer.Root,lane.Producer.Work,pool}{
   if err:=setSCMFixtureACL(path,writable);err!=nil{t.Errorf("restore fixture ACL %s: %v",path,err)}
  }
 })
 if err:=setSCMFixtureACL(lane.Producer.Work,writable);err!=nil{t.Fatal(err)}
 for _,item:=range []struct{path string;role ficustody.IndependentParentRole;id ficustody.ProducerID}{
  {root,ficustody.ACLAnchorParent,""},
  {lane.Producer.Root,ficustody.ACLProducerParent,ficustody.USNProducer},
 }{
  raw,err:=ficustody.IndependentParentSDDL(out.writers,item.id,item.role)
  if err!=nil{t.Fatal(err)}
  if err:=setSCMFixtureACL(item.path,raw);err!=nil{t.Fatal(err)}
 }
 raw,err:=ficustody.BoundedPoolSDDL(out.writers)
 if err!=nil{t.Fatal(err)}
 if err:=setSCMFixtureACL(pool,raw);err!=nil{t.Fatal(err)}
 roots,err:=ficustody.InspectBoundedRootInventory(out.placement.Working,out.placement.SenderPool,out.writers)
 if err!=nil{t.Fatal(err)}
 out.witness=roots[0]
 policy:=ficustody.ProducerCapacityPolicy{RolloverBytes:1024,WorkingMultiplier:3}
 out.policies=ficustody.ProducerCapacityPolicies{Collector:policy,Governed:policy,USN:policy,Security:policy}
 m,err:=ficustody.MeasureQuiescentProducerPartition(ctx,out.placement,out.witness,out.writers,out.policies,ficustody.USNProducer,100)
 if err!=nil{t.Fatal(err)}
 if m.Payload.UsedBytes!=0{t.Fatal("fixture not empty")}
 out.target=m.Payload
 out.peer=ficustody.AccountedRoot{ID:"fixture-peer",VolumeID:out.target.VolumeID,LimitBytes:4096,MinFreeBytes:1}
 out.file=filepath.Join(lane.Producer.Work,"interrupted.bin")
 return out
}
