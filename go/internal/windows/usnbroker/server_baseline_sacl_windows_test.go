// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package usnbroker

import (
 "bufio"
 "encoding/json"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/serverbaseline"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/privilegedaudit"
)

func TestFIv1ServerBaselineBrokerRequiresLiveFrozenVolumeAndRun(t *testing.T){
 state:=t.TempDir()
 snap,err:=newAuthoritySnapshot([]string{`G:\FI-Test`},brokerHostTestSources(t))
 if err!=nil{t.Fatal(err)}
 source:=snap.serverSources["G"]
 attempt,_,err:=serverbaseline.OpenInitial(state,source)
 if err!=nil{t.Fatal(err)}
 req:=request{
  Operation:operationServerBaselineSACL,
  GovernedRoot:source.Root,BaselineScopeID:source.CaptureScopeID,
  BaselineRunID:attempt.RunID,FileReferenceNumber:1337,SequenceNumber:7,
 }
 if _,err:=snap.authorizeServerBaselineSACL(state,req);err!=nil{t.Fatalf("live server baseline SACL denied: %v",err)}
 for name,mutate:=range map[string]func(*request){
  "path instead of drive root":func(v *request){v.GovernedRoot=`G:\FI-Test`},
  "unregistered source root":func(v *request){v.GovernedRoot=`D:\`},
  "cross-volume root":func(v *request){v.GovernedRoot=`C:\`},
  "wrong volume scope":func(v *request){v.BaselineScopeID="volume-forged"},
  "wrong run":func(v *request){v.BaselineRunID="other-run"},
  "old governed SACL opcode":func(v *request){v.Operation=operationSACL},
  "oversized object reference":func(v *request){v.FileReferenceNumber=1<<48},
 }{
  t.Run(name,func(t *testing.T){
   candidate:=req;mutate(&candidate)
   if _,err:=snap.authorizeServerBaselineSACL(state,candidate);err==nil{
    t.Fatalf("unapproved server-wide privilege granted to %+v",candidate)
   }
  })
 }
 dir,err:=serverbaseline.SourceStateDir(state,source)
 if err!=nil{t.Fatal(err)}
 receipt:=filepath.Join(dir,"run-"+attempt.RunID+".json")
 if err:=os.WriteFile(receipt,[]byte("{}\n"),0600);err!=nil{t.Fatal(err)}
 if _,err:=snap.authorizeServerBaselineSACL(state,req);err==nil{
  t.Fatal("already sealed run permitted additional privileged access")
 }
}
func TestFIv1ServerBaselineBrokerRejectsMissingAttempt(t *testing.T){
 snap,err:=newAuthoritySnapshot([]string{`G:\FI-Test`},brokerHostTestSources(t))
 if err!=nil{t.Fatal(err)}
 source:=snap.serverSources["G"]
 req:=request{Operation:operationServerBaselineSACL,GovernedRoot:source.Root,
  BaselineScopeID:source.CaptureScopeID,BaselineRunID:"missing-original-run",
  FileReferenceNumber:11,SequenceNumber:1}
 if _,err:=snap.authorizeServerBaselineSACL(t.TempDir(),req);err==nil{
  t.Fatal("missing original durable run authorized")
 }
}
func TestFIv1ServerBaselinePrivilegedAuditIsDurableAndSourceBound(t *testing.T){
 programData:=t.TempDir()
 t.Setenv("ProgramData",programData)
 root,err:=privilegedaudit.Directory()
 if err!=nil{t.Fatal(err)}
 if err:=os.MkdirAll(root,0700);err!=nil{t.Fatal(err)}
 event:=serverBaselinePrivilegedAccessAudit{
  Version:serverBaselinePrivilegedAuditVersion,
  ObservedUTC:"2026-11-30T15:30:00Z",Operation:"ServerBaselineReadSACL",
  Outcome:"Denied",SourceScopeID:"volume-test",VolumeRoot:`G:\`,
  RunID:"original-run",FileReferenceNumber:777,SequenceNumber:4,
  Error:"explicit denial",
 }
 if err:=appendServerBaselinePrivilegedAccessAudit(event);err!=nil{t.Fatal(err)}
 event.Outcome="ReadFailed"
 if err:=appendServerBaselinePrivilegedAccessAudit(event);err!=nil{t.Fatal(err)}
 file,err:=os.Open(filepath.Join(root,privilegedaudit.AuditName))
 if err!=nil{t.Fatal(err)}
 rows:=0
 scan:=bufio.NewScanner(file)
 for scan.Scan(){
  var got serverBaselinePrivilegedAccessAudit
  if err:=json.Unmarshal(scan.Bytes(),&got);err!=nil{t.Fatal(err)}
  if got.RunID!=event.RunID||got.FileReferenceNumber!=event.FileReferenceNumber||
   got.SourceScopeID!=event.SourceScopeID||got.Operation!="ServerBaselineReadSACL"{
   t.Fatalf("audit record lost source binding: %+v",got)
  }
  rows++
 }
 if err:=scan.Err();err!=nil{t.Fatal(err)}
 if rows!=2{t.Fatalf("audit lost attempted/read outcome: %d",rows)}
 if err:=file.Close();err!=nil{t.Fatal(err)}
 // Losing the installer-owned directory must NEVER trigger a new
 // helper-created directory under the collector's state or an untrusted path.
 if err:=os.Remove(filepath.Join(root,privilegedaudit.AuditName));err!=nil{t.Fatal(err)}
 if err:=os.Remove(root);err!=nil{t.Fatal(err)}
 if err:=appendServerBaselinePrivilegedAccessAudit(event);err==nil{
  t.Fatal("absent protected helper audit directory was implicitly created")
 }
 if _,err:=os.Stat(root);!os.IsNotExist(err){
  t.Fatalf("helper unexpectedly created its unprovisioned root: %v",err)
 }
}
func TestFIv1ServerBaselineSACLNeverOverwritesGovernedScope(t *testing.T){
 snap,err:=newAuthoritySnapshot([]string{`G:\FI-Test`},brokerHostTestSources(t))
 if err!=nil{t.Fatal(err)}
 if snap.allowsGovernedRoot(`G:\`)||snap.allowsGovernedRoot(`C:\`){
  t.Fatal("server-wide authority leaked into normal governed-root operation")
 }
 if !snap.allowsGovernedRoot(`G:\FI-Test`){t.Fatal("governed-root authority was lost")}
 if !strings.EqualFold(snap.serverSources["G"].Root,`G:\`){
  t.Fatal("independently inventoried server volume root was changed")
 }
}

func TestServerBaselineGroupAuditWaitsForOneDurableFlush(t *testing.T) {
 queue:=make(chan serverBaselineAuditAppend,serverBaselineAuditGroupMax)
 results:=make([]chan error,serverBaselineAuditGroupMax)
 for i:=0;i<serverBaselineAuditGroupMax;i++{
  results[i]=make(chan error,1)
  queue<-serverBaselineAuditAppend{
   item:serverBaselinePrivilegedAccessAudit{
    Version:serverBaselinePrivilegedAuditVersion,
    RunID:fmt.Sprintf("run-%d",i),
   },
   done:results[i],
  }
 }
 close(queue)
 calls:=0
 runServerBaselineAuditDispatcher(queue,func(items []serverBaselinePrivilegedAccessAudit)error{
  calls++
  if len(items)!=serverBaselineAuditGroupMax {t.Fatalf("expected one bounded group, got %d",len(items))}
  for i,item:=range items {
   if item.RunID!=fmt.Sprintf("run-%d",i) {t.Fatalf("audit order changed index=%d value=%q",i,item.RunID)}
   if len(results[i])!=0 {t.Fatalf("request acknowledged before group flush at %d",i)}
  }
  return nil
 })
 if calls!=1 {t.Fatalf("audit group flush count=%d, want 1",calls)}
 for i,result:=range results{
  if err:=<-result;err!=nil{t.Fatalf("request %d not acknowledged after flush: %v",i,err)}
 }
}

func TestServerBaselineGroupAuditFailureDeniesEveryRequest(t *testing.T) {
 queue:=make(chan serverBaselineAuditAppend,serverBaselineAuditGroupMax)
 results:=make([]chan error,serverBaselineAuditGroupMax)
 for i:=0;i<serverBaselineAuditGroupMax;i++{
  results[i]=make(chan error,1)
  queue<-serverBaselineAuditAppend{
   item:serverBaselinePrivilegedAccessAudit{Version:serverBaselinePrivilegedAuditVersion},
   done:results[i],
  }
 }
 close(queue)
 failure:=errors.New("durable audit sync unavailable")
 runServerBaselineAuditDispatcher(queue,func(items []serverBaselinePrivilegedAccessAudit)error{
  return failure
 })
 for i,result:=range results {
  if err:=<-result;!errors.Is(err,failure){t.Fatalf("request %d accepted after group audit failure: %v",i,err)}
 }
}

func TestServerBaselineAuditGroupRejectsOversizedEntryBeforeWrite(t *testing.T) {
 base:=t.TempDir()
 t.Setenv("ProgramData",base)
 dir,err:=privilegedaudit.Directory()
 if err!=nil {t.Fatal(err)}
 if err:=os.MkdirAll(dir,0700);err!=nil{t.Fatal(err)}
 invalid:=serverBaselinePrivilegedAccessAudit{Error:strings.Repeat("x",4097)}
 if err:=flushServerBaselineAuditGroup([]serverBaselinePrivilegedAccessAudit{invalid});err==nil{
  t.Fatal("oversized audit record accepted")
 }
 if _,err:=os.Stat(filepath.Join(dir,privilegedaudit.AuditName));!os.IsNotExist(err) {
  t.Fatalf("rejected audit batch touched durable stream: %v",err)
 }
}
