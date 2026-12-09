// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package filewitness

import(
 "errors"
 "os"
 "path/filepath"
 "strings"
 "testing"
)

// Exercise the long, nested isolated-build paths as well as ordinary
// paths. An equal-sized replacement is not the original NTFS object.
func TestEagerIdentityLongPathAndHardLink(t *testing.T){
 dir:=t.TempDir()
 for len(dir)<310{dir=filepath.Join(dir,strings.Repeat("nested",8))}
 if err:=os.MkdirAll(dir,0700);err!=nil{t.Fatal(err)}
 path:=filepath.Join(dir,"original.json")
 link:=filepath.Join(dir,"linked.json")
 replacement:=filepath.Join(dir,"replacement.json")
 if err:=os.WriteFile(path,[]byte("same"),0600);err!=nil{t.Fatal(err)}
 if err:=os.Link(path,link);err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(replacement,[]byte("same"),0600);err!=nil{t.Fatal(err)}
 before,err:=Lstat(path);if err!=nil{t.Fatal(err)}
 f,err:=os.Open(path);if err!=nil{t.Fatal(err)}
 opened,err:=f.Stat();if err!=nil{f.Close();t.Fatal(err)}
 alias,err:=Lstat(link);if err!=nil{f.Close();t.Fatal(err)}
 after,err:=Lstat(path);if err!=nil{f.Close();t.Fatal(err)}
 if err:=f.Close();err!=nil{t.Fatal(err)}
 if !os.SameFile(before,opened)||!os.SameFile(opened,alias)||!os.SameFile(before,after){t.Fatal("same native file rejected")}
 if err:=os.Remove(path);err!=nil{t.Fatal(err)}
 if _,err:=Lstat(path);!errors.Is(err,os.ErrNotExist){t.Fatal("missing identity not recognized",err)}
 if err:=os.Rename(replacement,path);err!=nil{t.Fatal(err)}
 changed,err:=Lstat(path);if err!=nil{t.Fatal(err)}
 if os.SameFile(before,changed)||before.Size()!=changed.Size(){t.Fatal("replacement accepted as original")}
}
