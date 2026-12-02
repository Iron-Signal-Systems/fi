// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package rooteval

import (
 "os"
 "path/filepath"
 "strings"
 "testing"
)

func TestInspectCompletedNeverRecoversOrTruncates(t *testing.T){
 dir:=t.TempDir()
 j,err:=Open(dir,"root","run","started")
 if err!=nil{t.Fatal(err)}
 b:=Batch{ManifestPath:"manifest",ManifestSHA256:strings.Repeat("a",64),DataSHA256:strings.Repeat("b",64),RecordCount:1}
 if err:=j.Commit(j.Status().Tail,Counters{Entries:1,FileObservations:1},[]Batch{b});err!=nil{t.Fatal(err)}
 want,err:=j.CatalogSHA256()
 if err!=nil{t.Fatal(err)}
 if err:=j.Close();err!=nil{t.Fatal(err)}
 visits:=0
 p,digest,err:=InspectCompleted(dir,"root","run","started",func(got Batch)error{
  visits++
  if got!=b{t.Fatal("wrong batch")}
  return nil
 })
 if err!=nil||digest!=want||visits!=1||p.FileObservations!=1{t.Fatalf("read-only inspection failed: %v",err)}
 path:=filepath.Join(dir,"manifests.jsonl")
 f,err:=os.OpenFile(path,os.O_APPEND|os.O_WRONLY,0600)
 if err!=nil{t.Fatal(err)}
 if _,err:=f.WriteString("uncommitted tail");err!=nil{t.Fatal(err)}
 if err:=f.Close();err!=nil{t.Fatal(err)}
 before,err:=os.ReadFile(path)
 if err!=nil{t.Fatal(err)}
 if _,_,err:=InspectCompleted(dir,"root","run","started",func(Batch)error{return nil});err==nil{t.Fatal("unsealed tail accepted")}
 after,err:=os.ReadFile(path)
 if err!=nil||string(after)!=string(before){t.Fatal("read-only verifier truncated evidence")}
 missing:=filepath.Join(dir,"missing")
 if _,_,err:=InspectCompleted(missing,"root","run","started",func(Batch)error{return nil});err==nil{t.Fatal("missing run accepted")}
 if _,err:=os.Stat(missing);!os.IsNotExist(err){t.Fatal("read-only verifier initialized missing run")}
}
