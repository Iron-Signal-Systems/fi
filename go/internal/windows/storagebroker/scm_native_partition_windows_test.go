// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "context"
 "fmt"
 "errors"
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
 cleanupHandle windows.Handle
}

// Keep the installer-style administrative handles acquired before the
// restrictive DACL is applied. Restoring through these handles neither
// depends on implicit owner rights nor changes the production ACL.
func openSCMFixtureACLHandle(path string)(windows.Handle,error){
 p,err:=windows.UTF16PtrFromString(path)
 if err!=nil{return windows.InvalidHandle,err}
 h,err:=windows.CreateFile(p,windows.WRITE_DAC|windows.WRITE_OWNER|windows.READ_CONTROL,
  windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,nil,
  windows.OPEN_EXISTING,windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,0)
 if err!=nil{return windows.InvalidHandle,fmt.Errorf("open fixture ACL handle %s: %w",path,err)}
 return h,nil
}

func setSCMFixtureACL(h windows.Handle,raw string) error {
 sd,err:=windows.SecurityDescriptorFromString(raw)
 if err!=nil{return err}
 owner,_,err:=sd.Owner()
 if err!=nil{return err}
 dacl,_,err:=sd.DACL()
 if err!=nil{return err}
 return windows.SetSecurityInfo(h,windows.SE_FILE_OBJECT,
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
 retirement:=filepath.Join(root,ficustody.BoundedRetirementDirectoryName)
 lock:=filepath.Join(retirement,ficustody.BoundedCleanupLockName)
 for _,dir:=range []string{lane.Producer.Work,pool,retirement}{
  if err:=os.MkdirAll(dir,0700);err!=nil{t.Fatal(err)}
 }
 if err:=os.WriteFile(lock,nil,0600);err!=nil{t.Fatal(err)}
 // Pre-open a fixture-only native read/write handle before protecting the
 // lock. It supplies contention without impersonating an installed FI
 // authority or weakening the production lock ACL.
 wide,err:=windows.UTF16PtrFromString(lock)
 if err!=nil{t.Fatal(err)}
 out.cleanupHandle,err=windows.CreateFile(wide,windows.GENERIC_READ|windows.GENERIC_WRITE,
  windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,nil,
  windows.OPEN_EXISTING,windows.FILE_FLAG_OPEN_REPARSE_POINT,0)
 if err!=nil{t.Fatalf("open fixture cleanup contender: %v",err)}
 t.Cleanup(func(){if err:=windows.CloseHandle(out.cleanupHandle);err!=nil{t.Errorf("close fixture cleanup contender: %v",err)}})
 // The LocalSystem fixture can write the disposable leaf, but its
 // root and producer parent retain exact production ACL definitions.
 const writable="O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)"
 handles:=map[string]windows.Handle{}
 // Cleanup registration precedes any ACL mutation. The pinned handles
 // were opened on fixture-created objects with the original permissive
 // DACL and remain valid even when fresh WRITE_DAC opens are denied.
 t.Cleanup(func(){
  for _,path:=range []string{root,lane.Producer.Root,lane.Producer.Work,pool,retirement,lock}{
   if h,ok:=handles[path];ok{
    if err:=errors.Join(setSCMFixtureACL(h,writable),windows.CloseHandle(h));err!=nil{
     t.Errorf("restore fixture ACL %s: %v",path,err)
    }
   }
  }
 })
 for _,path:=range []string{root,lane.Producer.Root,lane.Producer.Work,pool,retirement,lock}{
  h,err:=openSCMFixtureACLHandle(path)
  if err!=nil{t.Fatal(err)}
  handles[path]=h
 }
 apply:=func(path,raw string){
  t.Helper()
  if err:=setSCMFixtureACL(handles[path],raw);err!=nil{t.Fatalf("apply fixture ACL %s: %v",path,err)}
 }
 // Apply children first so parent protection does not interfere with
 // installation of a descendant's independent protected DACL.
 lockSDDL,err:=ficustody.BoundedCleanupLockSDDL(out.writers)
 if err!=nil{t.Fatal(err)}
 retirementSDDL,err:=ficustody.BoundedRetirementStateSDDL(out.writers)
 if err!=nil{t.Fatal(err)}
 apply(lock,lockSDDL)
 apply(retirement,retirementSDDL)
 apply(lane.Producer.Work,writable)
 for _,item:=range []struct{path string;role ficustody.IndependentParentRole;id ficustody.ProducerID}{
  {lane.Producer.Root,ficustody.ACLProducerParent,ficustody.USNProducer},
  {root,ficustody.ACLAnchorParent,""},
 }{
  raw,err:=ficustody.IndependentParentSDDL(out.writers,item.id,item.role)
  if err!=nil{t.Fatal(err)}
  apply(item.path,raw)
 }
 raw,err:=ficustody.BoundedPoolSDDL(out.writers)
 if err!=nil{t.Fatal(err)}
 apply(pool,raw)
 roots,err:=ficustody.InspectBoundedRootInventory(out.placement.Working,out.placement.SenderPool,out.writers)
 if err!=nil{t.Fatalf("admit native fixture roots: %v",err)}
 out.witness=roots[0]
 policy:=ficustody.ProducerCapacityPolicy{RolloverBytes:1024,WorkingMultiplier:3}
 out.policies=ficustody.ProducerCapacityPolicies{Collector:policy,Governed:policy,USN:policy,Security:policy}
 m,err:=ficustody.MeasureQuiescentProducerPartition(ctx,out.placement,out.witness,out.writers,out.policies,ficustody.USNProducer,100)
 if err!=nil{t.Fatalf("measure empty fixture partition: %v",err)}
 if m.Payload.UsedBytes!=0{t.Fatal("fixture not empty")}
 out.target=m.Payload
 out.peer=ficustody.AccountedRoot{ID:"fixture-peer",VolumeID:out.target.VolumeID,LimitBytes:4096,MinFreeBytes:1}
 out.file=filepath.Join(lane.Producer.Work,"interrupted.bin")
 return out
}

// The production guard validates the exact retirement/lock ACLs and native
// object identity. The test-only pre-opened handle contends on the same
// byte range, since this CI runner is not the installed FI authority.
func (n scmNativePartition) withFixtureCleanupGuard(fn func()error)(retErr error){
 if fn==nil{return ficustody.ErrAccountingAccess}
 if g,err:=ficustody.TryBoundedCleanupGuard(n.witness,n.writers,true);err==nil{
  return errors.Join(errors.New("non-authority unexpectedly acquired exclusive cleanup guard"),g.Close())
 }else if !errors.Is(err,windows.ERROR_ACCESS_DENIED){
  return fmt.Errorf("expected authority-only write denial: %w",err)
 }
 shared,err:=ficustody.TryBoundedCleanupGuard(n.witness,n.writers,false)
 if err!=nil{return fmt.Errorf("open protected shared guard: %w",err)}
 var ov windows.Overlapped
 // A real shared lock must prevent a competing exclusive byte-range lock.
 err=windows.LockFileEx(n.cleanupHandle,3,0,1,0,&ov)
 if err==nil{
  return errors.Join(errors.New("exclusive contender bypassed shared guard"),windows.UnlockFileEx(n.cleanupHandle,0,1,0,&ov),shared.Close())
 }
 if !errors.Is(err,windows.ERROR_LOCK_VIOLATION){
  return errors.Join(fmt.Errorf("unexpected native contention: %w",err),shared.Close())
 }
 if err:=shared.Close();err!=nil{return err}
 ov=windows.Overlapped{}
 if err:=windows.LockFileEx(n.cleanupHandle,3,0,1,0,&ov);err!=nil{return err}
 defer func(){retErr=errors.Join(retErr,windows.UnlockFileEx(n.cleanupHandle,0,1,0,&ov))}()
 if g,err:=ficustody.TryBoundedCleanupGuard(n.witness,n.writers,false);err==nil{
  return errors.Join(errors.New("shared guard bypassed exclusive fixture lock"),g.Close())
 }else if !errors.Is(err,ficustody.ErrCleanupBusy){
  return fmt.Errorf("expected cleanup busy: %w",err)
 }
 if err:=fn();err!=nil{return err}
 // Fence must still exclude startup readers after ledger commitment.
 if g,err:=ficustody.TryBoundedCleanupGuard(n.witness,n.writers,false);err==nil{
  return errors.Join(errors.New("shared guard admitted before reconciliation fence released"),g.Close())
 }else if !errors.Is(err,ficustody.ErrCleanupBusy){return err}
 return nil
}
