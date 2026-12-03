// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package rooteval

import("encoding/json";"os";"path/filepath";"strings";"testing")

func TestCompletedTaskCleanupRequiresProtectedProof(t *testing.T){
 working:=t.TempDir()
 dir:=filepath.Join(working,"collector","state","server-baselines","volume-test","runs","run-test")
 if err:=os.MkdirAll(dir,0700);err!=nil{t.Fatal(err)}
 p:=Progress{Version:Version,Root:"test",RunID:"run-test",StartedUTC:"start",Head:5,Tail:5}
 raw,err:=json.Marshal(p);if err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(filepath.Join(dir,"progress.json"),raw,0600);err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(filepath.Join(dir,"manifests.jsonl"),nil,0600);err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(filepath.Join(dir,"tasks.jsonl"),[]byte("test\n"),0600);err!=nil{t.Fatal(err)}
 visit:=func(Batch)error{return nil}
 got,catalog,err:=InspectCompleted(dir,p.Root,p.RunID,p.StartedUTC,visit)
 if err!=nil||got!=p{t.Fatal("initial verification",err)}
 if err:=os.Remove(filepath.Join(dir,"tasks.jsonl"));err!=nil{t.Fatal(err)}
 if _,_,err:=InspectCompleted(dir,p.Root,p.RunID,p.StartedUTC,visit);err==nil{t.Fatal("missing task file without proof accepted")}
 proof,err:=NewCompletedTaskCleanup(p,catalog,strings.Repeat("a",64),strings.Repeat("b",64));if err!=nil{t.Fatal(err)}
 marker,err:=CompletedTaskCleanupPath(dir);if err!=nil{t.Fatal(err)}
 if err:=os.MkdirAll(filepath.Dir(marker),0700);err!=nil{t.Fatal(err)}
 raw,err=json.Marshal(proof);if err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(marker,raw,0600);err!=nil{t.Fatal(err)}
 if _,_,err:=InspectCompleted(dir,p.Root,p.RunID,p.StartedUTC,visit);err!=nil{t.Fatal("cleanup proof not accepted",err)}
 proof.Progress.Entries++
 raw,_=json.Marshal(proof)
 if err:=os.WriteFile(marker,raw,0600);err!=nil{t.Fatal(err)}
 if _,_,err:=InspectCompleted(dir,p.Root,p.RunID,p.StartedUTC,visit);err==nil{t.Fatal("changed checkpoint accepted")}
}
