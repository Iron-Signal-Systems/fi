// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import (
	"os"
	"path/filepath"
	"testing"
    "golang.org/x/sys/windows"

	"github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

func TestIndependentCustodyRefusesExistingRoot(t *testing.T){
	root:=filepath.Join(t.TempDir(),"custody")
	if err:=os.Mkdir(root,0700);err!=nil{t.Fatal(err)}
	sentinel:=filepath.Join(root,"existing-evidence")
	if err:=os.WriteFile(sentinel,[]byte("preserve"),0600);err!=nil{t.Fatal(err)}
	l,err:=ficustody.NewIndependentWindowsLayout(root)
	if err!=nil{t.Fatal(err)}
	ids:=IndependentFIIdentities{}
	ids.Server.SID="S-1-5-21-111111111-222222222-333333333-1001"
	ids.Governed.SID="S-1-5-21-111111111-222222222-333333333-1002"
	ids.Source.SID="S-1-5-21-111111111-222222222-333333333-1003"
	ids.Sender.SID="S-1-5-21-111111111-222222222-333333333-1004"
	if _,_,err:=provisionIndependentFreshCustody(l,ids);err==nil{t.Fatal("existing root adopted")}
	raw,err:=os.ReadFile(sentinel)
	if err!=nil||string(raw)!="preserve"{t.Fatal("existing custody changed")}
}

func TestIndependentNativeFreshProvisionAndRollback(t *testing.T){
 // The actual installer requires an elevated administrator. The Windows
 // CI runner must execute this native test rather than silently skip it.
 if !windows.GetCurrentProcessToken().IsElevated(){
  if os.Getenv("GITHUB_ACTIONS")=="true"{t.Fatal("native fresh custody CI requires an elevated token")}
  t.Skip("native installer test requires elevation")
 }
 root:=filepath.Join(t.TempDir(),"custody")
 l,err:=ficustody.NewIndependentWindowsLayout(root)
 if err!=nil{t.Fatal(err)}
 ids:=IndependentFIIdentities{}
 ids.Server.SID="S-1-5-21-111111111-222222222-333333333-1001"
 ids.Governed.SID="S-1-5-21-111111111-222222222-333333333-1002"
 ids.Source.SID="S-1-5-21-111111111-222222222-333333333-1003"
 ids.Sender.SID="S-1-5-21-111111111-222222222-333333333-1004"
 witnesses,rollback,err:=provisionIndependentFreshCustody(l,ids)
 if err!=nil{t.Fatal(err)}
 if len(witnesses)!=29||rollback==nil{t.Fatal("incomplete native installation")}
 again,err:=ficustody.VerifyIndependentInstalledLayout(l,ids.Writers())
 if err!=nil||len(again)!=len(witnesses){t.Fatalf("native readback failed: %v",err)}
 for i,w:=range witnesses{if w!=again[i]{t.Fatalf("native object %d changed",i)}}
 if err:=rollback();err!=nil{t.Fatal(err)}
 if _,err:=os.Lstat(root);!os.IsNotExist(err){t.Fatal("empty transaction-owned custody survived rollback")}
}
