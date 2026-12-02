//go:build !windows

package telemetrybackend

import (
 "os"
 "path/filepath"
 "strings"
 "testing"
)

func TestC1PerformanceImportDurableCursorAndReplay(t *testing.T){
 dir:=t.TempDir();if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
 logPath:=filepath.Join(t.TempDir(),"c1.log")
 event:=C1EventPrefix+`{"version":"fi-c1-generation-performance/1","observed_at":"2026-12-02T21:00:00Z","revision":"NOT_OBSERVED","source_id":"22b","generation_id":"g1","receipt_sha256":"`+strings.Repeat("a",64)+`","records":5,"ingestion_ns":10,"end_to_end_ns":20,"canonical_accepted":true,"independently_verified":true,"performance":{}}`
 if err:=os.WriteFile(logPath,[]byte("unrelated log\n"+event),0600);err!=nil{t.Fatal(err)}
 if n,err:=ImportC1Performance(dir,logPath,"c220");err!=nil||n!=0{t.Fatalf("partial line: %d %v",n,err)}
 f,err:=os.OpenFile(logPath,os.O_APPEND|os.O_WRONLY,0600);if err!=nil{t.Fatal(err)}
 if _,err=f.WriteString("\n");err!=nil{t.Fatal(err)};f.Close()
 if n,err:=ImportC1Performance(dir,logPath,"c220");err!=nil||n!=1{t.Fatalf("complete event: %d %v",n,err)}
 got,err:=ReadPending(dir,5);if err!=nil||len(got)!=1||got[0].Entry.Stream!="events"{t.Fatalf("custody %v %v",got,err)}
 if n,err:=ImportC1Performance(dir,logPath,"c220");err!=nil||n!=0{t.Fatalf("cursor: %d %v",n,err)}
 if err=os.Remove(filepath.Join(dir,c1CursorName));err!=nil{t.Fatal(err)}
 if n,err:=ImportC1Performance(dir,logPath,"c220");err!=nil||n!=1{t.Fatalf("replay: %d %v",n,err)}
 replay,err:=ReadPending(dir,5);if err!=nil||len(replay)!=1||replay[0].SHA256!=got[0].SHA256{t.Fatal("replay duplicated or changed event")}
 if err=os.Rename(logPath,logPath+".old");err!=nil{t.Fatal(err)}
 if err=os.WriteFile(logPath,[]byte(event+"\n"),0600);err!=nil{t.Fatal(err)}
 if _,err=ImportC1Performance(dir,logPath,"c220");err==nil{t.Fatal("rotation silently skipped")}
}
