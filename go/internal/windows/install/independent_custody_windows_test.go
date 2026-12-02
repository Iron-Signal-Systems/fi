// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import (
	"os"
	"path/filepath"
	"testing"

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
