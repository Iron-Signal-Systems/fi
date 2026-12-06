// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package rooteval

import("encoding/json";"os";"path/filepath";"strings";"testing")

func TestSegmentedJournalRequiresProtectedRetirementProof(t *testing.T){
 working:=t.TempDir()
 dir:=filepath.Join(working,"collector","state","server-baselines","volume-test","runs","run-test")
 if err:=os.MkdirAll(dir,0700);err!=nil{t.Fatal(err)}
 q,err:=newTaskSegmentStream(dir,taskSegmentBytes);if err!=nil{t.Fatal(err)}
 // One complete segment and a partial suffix, with an exact record
 // boundary at the retirement floor and the end of the remaining task.
 task:=[]byte("\"x\"\n")
 rawTasks:=[]byte(strings.Repeat(string(task),int(taskSegmentBytes)/len(task)))
 if _,err:=q.WriteAt(rawTasks,0);err!=nil{t.Fatal(err)}
 if _,err:=q.WriteAt(task,taskSegmentBytes);err!=nil{t.Fatal(err)}
 if err:=q.Close();err!=nil{t.Fatal(err)}
 p:=Progress{Version:Version,Root:"test",RunID:"run-test",StartedUTC:"start",Head:taskSegmentBytes,Tail:taskSegmentBytes+int64(len(task))}
 raw,err:=json.Marshal(p);if err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(filepath.Join(dir,"progress.json"),raw,0600);err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(filepath.Join(dir,"manifests.jsonl"),nil,0600);err!=nil{t.Fatal(err)}
 if err:=os.Remove(filepath.Join(dir,taskSegmentName(0)));err!=nil{t.Fatal(err)}
 if _,err:=Open(dir,p.Root,p.RunID,p.StartedUTC);err==nil{t.Fatal("missing committed segment without proof accepted")}
 proof,err:=NewTaskRetirement(p,taskSegmentBytes,strings.Repeat("a",64));if err!=nil{t.Fatal(err)}
 marker,err:=TaskRetirementPath(dir);if err!=nil{t.Fatal(err)}
 if err:=os.MkdirAll(filepath.Dir(marker),0700);err!=nil{t.Fatal(err)}
 raw,err=json.Marshal(proof);if err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(marker,raw,0600);err!=nil{t.Fatal(err)}
 j,err:=Open(dir,p.Root,p.RunID,p.StartedUTC);if err!=nil{t.Fatal(err)}
 path,next,ok,err:=j.Next()
 if err!=nil||!ok||path!="x"||next!=p.Tail{t.Fatal("remaining task changed",path,next,ok,err)}
 if err:=j.Commit(next,Counters{Entries:1},nil);err!=nil{t.Fatal(err)}
 if err:=j.Close();err!=nil{t.Fatal(err)}
 if _,_,err:=InspectCompleted(dir,p.Root,p.RunID,p.StartedUTC,func(Batch)error{return nil});err!=nil{t.Fatal("completed segmented verification",err)}
 proof.RunID="other"
 raw,_=json.Marshal(proof)
 if err:=os.WriteFile(marker,raw,0600);err!=nil{t.Fatal(err)}
 if _,err:=Open(dir,p.Root,p.RunID,p.StartedUTC);err==nil{t.Fatal("foreign retirement proof accepted")}
}

func TestFinalPartialSegmentRetirementSurvivesRestart(t *testing.T){
 dir:=filepath.Join(t.TempDir(),"collector","state","server-baselines","scope","runs","run")
 j,err:=Open(dir,"root","run","started");if err!=nil{t.Fatal(err)}
 p:=j.Status()
 if _,ok,err:=NextTaskRetirement(p,0);err!=nil||ok{t.Fatal("unprocessed short segment eligible",err)}
 if err:=j.Commit(p.Tail,Counters{Entries:1},nil);err!=nil{t.Fatal(err)}
 p=j.Status()
 if err:=j.Close();err!=nil{t.Fatal(err)}
 floor,ok,err:=NextTaskRetirement(p,0)
 if err!=nil||!ok||floor!=p.Tail{t.Fatal("completed short segment not eligible",floor,ok,err)}
 name,size,err:=TaskRetirementSegment(floor)
 if err!=nil||name!=taskSegmentName(0)||size!=uint64(p.Tail){t.Fatal("incorrect final extent",name,size,err)}
 proof,err:=NewTaskRetirement(p,floor,strings.Repeat("b",64));if err!=nil{t.Fatal(err)}
 marker,err:=TaskRetirementPath(dir);if err!=nil{t.Fatal(err)}
 if err:=os.MkdirAll(filepath.Dir(marker),0700);err!=nil{t.Fatal(err)}
 raw,err:=json.Marshal(proof);if err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(marker,raw,0600);err!=nil{t.Fatal(err)}
 if err:=os.Remove(filepath.Join(dir,name));err!=nil{t.Fatal(err)}
 j,err=Open(dir,p.Root,p.RunID,p.StartedUTC);if err!=nil{t.Fatal(err)}
 if _,_,ok,err:=j.Next();err!=nil||ok{t.Fatal("retired work replayed",err)}
 if err:=j.Close();err!=nil{t.Fatal(err)}
 if _,_,err:=InspectCompleted(dir,p.Root,p.RunID,p.StartedUTC,func(Batch)error{return nil});err!=nil{t.Fatal(err)}
 if _,ok,err:=NextTaskRetirement(p,floor);err!=nil||ok{t.Fatal("retirement advanced twice",err)}
}
