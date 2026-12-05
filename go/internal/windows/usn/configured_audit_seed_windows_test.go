// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package usn

import (
 "os"
 "path/filepath"
 "testing"
)

func TestFreshConfiguredAuditRejectsExistingDescendants(t *testing.T){
 dir:=t.TempDir()
 if err:=requireEmptyFreshAuditDirectory(dir);err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(filepath.Join(dir,"existing.jsonl"),[]byte("prior"),0600);err!=nil{t.Fatal(err)}
 if err:=requireEmptyFreshAuditDirectory(dir);err==nil{t.Fatal("nonempty audit directory admitted to fresh seed")}
}
func TestConfiguredAuditOverlapIsComponentBounded(t *testing.T){
 if !configuredAuditOverlap(`C:\ProgramData\FI\privileged-access`,`c:\programdata\fi`){t.Fatal("ancestor overlap missed")}
 if configuredAuditOverlap(`C:\ProgramData\FI\privileged-access`,`C:\ProgramData\FI\privileged-access-other`){t.Fatal("sibling confused with root")}
}
