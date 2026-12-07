// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "os"
 "path/filepath"
 "testing"
 "time"
)

func TestBaselineCleanupHintExpiresAndInvalidates(t *testing.T){
 path:=filepath.Join(t.TempDir(),"progress.json")
 if err:=os.WriteFile(path,[]byte("initial"),0600);err!=nil{t.Fatal(err)}
 info,err:=os.Lstat(path);if err!=nil{t.Fatal(err)}
 now:=time.Now()
 hint,ok:=newBaselineCleanupHint(info,now)
 if !ok||!hint.matches(info,now.Add(5*time.Second)){t.Fatal("unchanged idle progress not skipped")}
 if hint.matches(info,now.Add(baselineCleanupRecheck)){t.Fatal("periodic recheck suppressed")}
 if hint.matches(nil,now){t.Fatal("missing file suppressed")}
 if err:=os.WriteFile(path,[]byte("different length"),0600);err!=nil{t.Fatal(err)}
 changed,err:=os.Lstat(path);if err!=nil{t.Fatal(err)}
 if hint.matches(changed,now){t.Fatal("changed size suppressed")}
 if err:=os.WriteFile(path,[]byte("initial"),0600);err!=nil{t.Fatal(err)}
 at:=info.ModTime().Add(2*time.Second)
 if err:=os.Chtimes(path,at,at);err!=nil{t.Fatal(err)}
 changed,err=os.Lstat(path);if err!=nil{t.Fatal(err)}
 if hint.matches(changed,now){t.Fatal("changed timestamp suppressed")}
}
