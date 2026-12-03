// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import (
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "golang.org/x/sys/windows"
)

func boundedFreshFixture(t *testing.T)(ficustody.BoundedPlacement,IndependentFIIdentities,map[string]string){
 t.Helper()
 // Canonicalize hosted runner TEMP, which can use an 8.3 path.
 base:=t.TempDir()
 wide,err:=windows.UTF16PtrFromString(base);if err!=nil{t.Fatal(err)}
 h,err:=windows.CreateFile(wide,windows.FILE_READ_ATTRIBUTES,windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,nil,windows.OPEN_EXISTING,windows.FILE_FLAG_BACKUP_SEMANTICS,0)
 if err!=nil{t.Fatal(err)}
 buf:=make([]uint16,32768)
 n,err:=windows.GetFinalPathNameByHandle(h,&buf[0],uint32(len(buf)),0)
 if err!=nil||n==0||n>=uint32(len(buf)){_ =windows.CloseHandle(h);t.Fatalf("long path: %d %v",n,err)}
 base=strings.TrimPrefix(windows.UTF16ToString(buf[:n]),`\\?\`)
 n,err=windows.GetFinalPathNameByHandle(h,&buf[0],uint32(len(buf)),1)
 _=windows.CloseHandle(h)
 if err!=nil||n==0||n>=uint32(len(buf)){t.Fatalf("native path: %d %v",n,err)}
 native:=windows.UTF16ToString(buf[:n])
 end:=strings.Index(native,`}\`)
 if end<0{t.Fatal("missing volume GUID")}
 drive:=strings.ToUpper(base[:1])
 root:=filepath.Join(base,"work")
 pool:=ficustody.BoundedRootSpec{Role:ficustody.BoundedSenderPool,Drive:drive,Path:filepath.Join(base,"pool"),MaxBytes:10000,MinFreeBytes:1}
 p,err:=ficustody.PlanBoundedPlacement(root,[]ficustody.BoundedRootSpec{{Role:ficustody.BoundedWorkingRoot,Drive:drive,Path:root,MaxBytes:10000,MinFreeBytes:1}},pool,[]string{drive},[]string{drive})
 if err!=nil{t.Fatal(err)}
 var ids IndependentFIIdentities
 ids.Server.SID="S-1-5-21-111111111-222222222-333333333-1001"
 ids.Governed.SID="S-1-5-21-111111111-222222222-333333333-1002"
 ids.Source.SID="S-1-5-21-111111111-222222222-333333333-1003"
 ids.Sender.SID="S-1-5-21-111111111-222222222-333333333-1004"
 ids.Security.SID="S-1-5-21-111111111-222222222-333333333-1005"
 return p,ids,map[string]string{drive:strings.ToLower(native[:end+2])}
}
func TestBoundedFreshRejectsExistingPoolBeforeWorkingMutation(t *testing.T){
 p,ids,guids:=boundedFreshFixture(t)
 if err:=os.Mkdir(p.SenderPool.Path,0700);err!=nil{t.Fatal(err)}
 sentinel:=filepath.Join(p.SenderPool.Path,"evidence")
 if err:=os.WriteFile(sentinel,[]byte("keep"),0600);err!=nil{t.Fatal(err)}
 if _,_,err:=provisionBoundedFreshCustody(p,ids,"test-source",guids);err==nil{t.Fatal("existing pool adopted")}
 if _,err:=os.Lstat(p.Anchor);!os.IsNotExist(err){t.Fatal("working root mutated before pool preflight")}
 raw,err:=os.ReadFile(sentinel);if err!=nil||string(raw)!="keep"{t.Fatal("existing evidence changed")}
}
func TestBoundedFreshNativeProvisionAndRollback(t *testing.T){
 if !windows.GetCurrentProcessToken().IsElevated(){
  if os.Getenv("GITHUB_ACTIONS")=="true"{t.Fatal("native bounded installer requires elevation")}
  t.Skip("native installer requires elevation")
 }
 p,ids,guids:=boundedFreshFixture(t)
 witnesses,rollback,err:=provisionBoundedFreshCustody(p,ids,"test-source",guids)
 if err!=nil{t.Fatal(err)}
 plan,err:=ficustody.BoundedInstallPlan(p,ids.Writers())
 if err!=nil||len(witnesses)!=len(plan)||rollback==nil{t.Fatalf("incomplete installation: %v",err)}
 if _,err:=os.Stat(filepath.Join(p.Anchor,"security","capture","anchor.json"));err!=nil{t.Fatal(err)}
 if _,err:=os.Lstat(filepath.Join(p.Anchor,"sender","stage"));!os.IsNotExist(err){t.Fatal("legacy stage created")}
 if err:=rollback();err!=nil{t.Fatal(err)}
 for _,root:=range []string{p.Anchor,p.SenderPool.Path}{if _,err:=os.Lstat(root);!os.IsNotExist(err){t.Fatalf("transaction root retained: %s %v",root,err)}}
}
