// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package ficustody

import (
    "strings"
    "testing"
)

func TestOneRootPerVolumeQueueLayout(t *testing.T){
    l,err:=NewWindowsLayout("C:\\ProgramData\\FI\\custody")
    if err!=nil{t.Fatal(err)}
    if l.Volumes!="C:\\ProgramData\\FI\\custody\\volumes" ||
        l.Spool!="C:\\ProgramData\\FI\\custody\\spool" ||
        l.Stage!="C:\\ProgramData\\FI\\custody\\stage" ||
        l.State!="C:\\ProgramData\\FI\\custody\\state" {
        t.Fatalf("layout mismatch: %+v",l)
    }
    a:="volume-"+strings.Repeat("a",32)
    b:="volume-"+strings.Repeat("b",32)
    aq,err:=l.VolumeUSNQueue(a)
    if err!=nil{t.Fatal(err)}
    bq,err:=l.VolumeUSNQueue(b)
    if err!=nil{t.Fatal(err)}
    if aq!="C:\\ProgramData\\FI\\custody\\volumes\\volume-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\usn"{
        t.Fatalf("unexpected queue: %q",aq)
    }
    if aq==bq{t.Fatal("two NTFS volumes shared a logical raw source queue")}
    if err:=l.VerifyConfiguredWriters(l.Volumes,l.Spool,l.Stage,l.State);err!=nil{
        t.Fatalf("valid writer topology rejected: %v",err)
    }
}
func TestCustodyLayoutRejectsUnsafeAndAmbiguousPaths(t *testing.T){
    for _,root:=range []string{
        "C:\\", "C:relative", "\\\\server\\share\\fi",
        "C:\\FI\\..\\data", "C:\\FI\\.\\custody",
        "C:\\FI\\\\custody", "C:/FI/custody",
        "C:\\FI\\bad.", "C:\\FI\\invalid?name",
    } {
        if _,err:=NewWindowsLayout(root);err==nil{
            t.Errorf("unsafe root %q accepted",root)
        }
    }
}
func TestCustodyLayoutRefusesSplitWritersAndUnsafeScope(t *testing.T){
    l,err:=NewWindowsLayout("C:\\ProgramData\\FI\\custody")
    if err!=nil{t.Fatal(err)}
    if err:=l.VerifyConfiguredWriters(l.Volumes,l.Spool,
        "G:\\FI\\stage",l.State);err==nil{
        t.Fatal("split FI custody writer outside server-level root accepted")
    }
    if err:=l.VerifyConfiguredWriters(l.Volumes,
        "C:\\ProgramData\\FI\\custody\\spool\\..\\else",l.Stage,l.State);err==nil{
        t.Fatal("ambiguous FI writer path accepted")
    }
    for _,scope:=range []string{"","volume-C","volume-"+strings.Repeat("g",32),
        "volume-"+strings.Repeat("A",32),"../volume-"+strings.Repeat("a",32)}{
        if _,err:=l.VolumeUSNQueue(scope);err==nil{
            t.Errorf("unsafe scope %q accepted",scope)
        }
    }
}
