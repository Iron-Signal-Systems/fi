// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
 "os"
 "path/filepath"
 "strings"
 "testing"
)

func TestIndependentNativeHandleWitness(t *testing.T){
 root:=t.TempDir()
 dir:=filepath.Join(root,"collector","state")
 if err:=os.MkdirAll(dir,0700);err!=nil{t.Fatal(err)}
 lock:=filepath.Join(dir,"spool-publish-boundary.lock")
 if err:=os.WriteFile(lock,nil,0600);err!=nil{t.Fatal(err)}
 d,_,err:=inspectIndependentPath(root,dir,true)
 if err!=nil{t.Fatal(err)}
 f,_,err:=inspectIndependentPath(root,lock,false)
 if err!=nil{t.Fatal(err)}
 if d.FileIndex==f.FileIndex||d.VolumeSerial!=f.VolumeSerial||
  !strings.EqualFold(f.FinalPath,d.FinalPath+"\\spool-publish-boundary.lock")||
  len(d.ACLSHA256)!=64||len(f.ACLSHA256)!=64{t.Fatalf("incorrect native witness: %+v %+v",d,f)}
 if _,_,err:=inspectIndependentPath(root,lock,true);err==nil{t.Fatal("file accepted as directory")}
 if _,_,err:=inspectIndependentPath(root,dir,false);err==nil{t.Fatal("directory accepted as file")}
 if _,_,err:=inspectIndependentPath(root,filepath.Dir(root),true);err==nil{t.Fatal("outside custody accepted")}
 alias:=filepath.Join(dir,"hardlink")
 if err:=os.Link(lock,alias);err!=nil{t.Fatal(err)}
 if _,_,err:=inspectIndependentPath(root,lock,false);err==nil{t.Fatal("hard-linked lock accepted")}
}
