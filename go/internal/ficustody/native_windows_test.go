// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import(
    "context"
    "os"
    "path/filepath"
    "testing"
)

func TestNativeCustodyDirectorySnapshotOnNTFS(t *testing.T){
    root:=t.TempDir()
    one:=filepath.Join(root,"volumes")
    two:=filepath.Join(one,"volume-test")
    if err:=os.MkdirAll(two,0700);err!=nil{t.Fatal(err)}
    if err:=os.Mkdir(filepath.Join(root,"spool"),0700);err!=nil{t.Fatal(err)}
    if err:=os.WriteFile(filepath.Join(two,"batch-001"),[]byte("FI test"),0600);err!=nil{t.Fatal(err)}
    got,err:=InspectNativeCustodyDirectories(context.Background(),root,16)
    if err!=nil{t.Fatal(err)}
    if got.DirectoriesVisited!=4 || len(got.Snapshot.Directories)!=3{
        t.Fatalf("missing native NTFS custody directories: %+v",got)
    }
    for _,edge:=range got.Snapshot.Directories{
        if edge.Directory==got.Snapshot.Root || edge.Directory==edge.Parent{
            t.Fatalf("bad native directory edge: %+v",edge)
        }
    }
    if _,err:=InspectNativeCustodyDirectories(context.Background(),root,2);err==nil{
        t.Fatal("native FI custody directory scan accepted truncated ancestry")
    }
}
func TestNativeCustodyRejectsNonExistingRoot(t *testing.T){
    if _,err:=InspectNativeCustodyDirectories(context.Background(),
        filepath.Join(t.TempDir(),"missing"),16);err==nil{
        t.Fatal("unverifiable FI custody root accepted")
    }
}

func TestNativeCustodyTaintsPreexistingOutsideHardlink(t *testing.T){
    root:=t.TempDir()
    actual:=filepath.Join(root,"queue", "FI-writer-item")
    if err:=os.MkdirAll(filepath.Dir(actual),0700);err!=nil{t.Fatal(err)}
    if err:=os.WriteFile(actual,[]byte("source-sensitive"),0600);err!=nil{t.Fatal(err)}
    external:=filepath.Join(t.TempDir(),"non-FI-alias")
    if err:=os.Link(actual,external);err!=nil{t.Fatalf("NTFS hardlink test requires supported local volume: %v",err)}
    got,err:=InspectNativeCustodyDirectories(context.Background(),root,16)
    if err!=nil{t.Fatal(err)}
    if len(got.Snapshot.Tainted)!=1{
        t.Fatalf("preexisting external hardlink FILE_ID was silently trusted: %+v",got.Snapshot.Tainted)
    }
}
