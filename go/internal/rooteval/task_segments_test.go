// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package rooteval

import (
 "bytes"
 "io"
 "os"
 "path/filepath"
 "sync"
 "testing"
)

func TestTaskSegmentStreamStableOffsetsAcrossBoundaries(t *testing.T){
 dir:=t.TempDir()
 q,err:=newTaskSegmentStream(dir,16)
 if err!=nil{t.Fatal(err)}
 want:=[]byte("\"root\"\n\"a-long-child-path\"\n\"third\"\n")
 for off:=0;off<len(want);{
  n:=5;if n>len(want)-off{n=len(want)-off}
  got,err:=q.WriteAt(want[off:off+n],int64(off))
  if err!=nil||got!=n{t.Fatal(got,err)}
  off+=n
 }
 if err:=q.Sync();err!=nil{t.Fatal(err)}
 var wg sync.WaitGroup
 for i:=0;i<16;i++{
  wg.Add(1)
  go func(){
   defer wg.Done()
   raw,err:=io.ReadAll(io.NewSectionReader(q,0,int64(len(want))))
   if err!=nil||!bytes.Equal(raw,want){t.Error("concurrent logical read changed",err)}
  }()
 }
 wg.Wait()
 if _,err:=q.WriteAt([]byte("overwrite"),0);err==nil{t.Fatal("overwrite accepted")}
 if err:=q.Close();err!=nil{t.Fatal(err)}
 q,err=openTaskSegmentStream(dir,16,0,int64(len(want)))
 if err!=nil{t.Fatal(err)}
 defer q.Close()
 raw,err:=io.ReadAll(io.NewSectionReader(q,12,int64(len(want)-12)))
 if err!=nil||!bytes.Equal(raw,want[12:]){t.Fatal("restart changed logical offsets",err)}
}

func TestTaskSegmentStreamRecoveryAndRetiredPrefix(t *testing.T){
 dir:=t.TempDir()
 q,err:=newTaskSegmentStream(dir,8)
 if err!=nil{t.Fatal(err)}
 want:=[]byte("0123456789abcdefghijklmnopqrstuvwxyz")
 if _,err:=q.WriteAt(want,0);err!=nil{t.Fatal(err)}
 if err:=q.Close();err!=nil{t.Fatal(err)}
 // An authority-approved floor at 16 preserves absolute positions.
 floor,err:=taskRetirementFloor(19,8)
 if err!=nil||floor!=16{t.Fatal(floor,err)}
 if err:=os.Remove(filepath.Join(dir,taskSegmentName(0)));err!=nil{t.Fatal(err)}
 q,err=openTaskSegmentStream(dir,8,floor,27)
 if err!=nil{t.Fatal(err)}
 defer q.Close()
 if _,err:=q.ReadAt(make([]byte,1),15);err==nil{t.Fatal("retired prefix accessible")}
 raw,err:=io.ReadAll(io.NewSectionReader(q,19,8))
 if err!=nil||!bytes.Equal(raw,want[19:27]){t.Fatal("retained suffix changed",err)}
 if _,err:=os.Stat(filepath.Join(dir,taskSegmentName(1)));err!=nil{t.Fatal("stream deleted authority-owned retired segment",err)}
 if _,err:=os.Stat(filepath.Join(dir,taskSegmentName(4)));!os.IsNotExist(err){t.Fatal("uncommitted suffix retained",err)}
 info,err:=os.Stat(filepath.Join(dir,taskSegmentName(3)))
 if err!=nil||info.Size()!=3{t.Fatal("uncommitted tail not truncated",err)}
 if _,err:=q.WriteAt([]byte("new tail"),27);err!=nil{t.Fatal(err)}
}

func TestTaskSegmentStreamRejectsMissingCommittedDataBeforeMutation(t *testing.T){
 dir:=t.TempDir()
 q,err:=newTaskSegmentStream(dir,8)
 if err!=nil{t.Fatal(err)}
 if _,err:=q.WriteAt(bytes.Repeat([]byte("x"),32),0);err!=nil{t.Fatal(err)}
 if err:=q.Close();err!=nil{t.Fatal(err)}
 if err:=os.Remove(filepath.Join(dir,taskSegmentName(1)));err!=nil{t.Fatal(err)}
 if _,err:=openTaskSegmentStream(dir,8,0,20);err==nil{t.Fatal("missing committed segment accepted")}
 if info,err:=os.Stat(filepath.Join(dir,taskSegmentName(3)));err!=nil||info.Size()!=8{t.Fatal("invalid recovery mutated staging",err)}
}

func TestTaskSegmentSyncReleasesFullWriter(t *testing.T){
 q,err:=newTaskSegmentStream(t.TempDir(),8)
 if err!=nil{t.Fatal(err)}
 defer q.Close()
 if _,err:=q.WriteAt([]byte("12345678"),0);err!=nil{t.Fatal(err)}
 if err:=q.Sync();err!=nil{t.Fatal(err)}
 if q.writer!=nil||q.writerIndex!=-1{t.Fatal("full committed segment retains writable handle")}
 if _,err:=q.WriteAt([]byte("abc"),8);err!=nil{t.Fatal(err)}
 if err:=q.Sync();err!=nil{t.Fatal(err)}
 if q.writer==nil||q.writerIndex!=1{t.Fatal("partial append handle unexpectedly closed")}
 if _,err:=q.WriteAt([]byte("defgh"),11);err!=nil{t.Fatal(err)}
 if err:=q.Sync();err!=nil{t.Fatal(err)}
 if q.writer!=nil{t.Fatal("second full segment retains writable handle")}
 raw,err:=io.ReadAll(io.NewSectionReader(q,0,16))
 if err!=nil||string(raw)!="12345678abcdefgh"{t.Fatal(string(raw),err)}
}

type missingTaskEntry struct{os.DirEntry}
func(e missingTaskEntry)Info()(os.FileInfo,error){return nil,os.ErrNotExist}
func TestTaskInspectionToleratesOnlyAuthorizedRetirementRace(t *testing.T){
 q,err:=newTaskSegmentStream(t.TempDir(),8)
 if err!=nil{t.Fatal(err)}
 if _,err:=q.WriteAt([]byte("12345678abcdefgh"),0);err!=nil{t.Fatal(err)}
 if err:=q.Close();err!=nil{t.Fatal(err)}
 entries,err:=os.ReadDir(q.dir);if err!=nil||len(entries)!=2{t.Fatal(entries,err)}
 entries[0]=missingTaskEntry{entries[0]}
 if _,_,_,err:=inspectTaskSegmentEntries(q,8,16,entries);err!=nil{t.Fatal("retired prefix blocked verification",err)}
 if _,_,_,err:=inspectTaskSegmentEntries(q,0,16,entries);!os.IsNotExist(err){t.Fatal("missing committed evidence accepted",err)}
 entries,err=os.ReadDir(q.dir);if err!=nil{t.Fatal(err)}
 entries[1]=missingTaskEntry{entries[1]}
 if _,_,_,err:=inspectTaskSegmentEntries(q,8,16,entries);!os.IsNotExist(err){t.Fatal("missing retained segment accepted",err)}
}
