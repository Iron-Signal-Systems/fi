// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package securityevent

import (
 "errors"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func TestRecoverSecurityReleaseAcrossCheckpointAndPublication(t *testing.T){
 path:=filepath.Join(t.TempDir(),"windows-security.json")
 before:=Checkpoint{Version:securityCheckpointVersion,Channel:securityChannel,LastEventRecordID:"10",UpdatedAt:formatCanonicalTime(time.Now())}
 after:=before
 after.LastEventRecordID="20"
 if err:=SaveCheckpoint(path,before);err!=nil{t.Fatal(err)}
 member:=spool.ReleasedBatch{BatchID:"security-test",ManifestSHA256:strings.Repeat("a",64),DataSHA256:strings.Repeat("b",64),RecordCount:2}
 txn:=releaseTransaction{Version:releaseTransactionVersion,Before:before,After:after,Members:[]spool.ReleasedBatch{member}}
 if err:=persistReleaseTransaction(pendingReleasePath(path),txn);err!=nil{t.Fatal(err)}
 interrupted:=errors.New("simulated release interruption")
 if _,err:=recoverReleaseTransaction(path,func(m []spool.ReleasedBatch)error{
  cp,err:=LoadCheckpoint(path)
  if err!=nil||cp!=after{t.Fatal("release before durable checkpoint")}
  if len(m)!=1||m[0]!=member{t.Fatal("release membership changed")}
  return interrupted
 });!errors.Is(err,interrupted){t.Fatalf("expected interruption: %v",err)}
 got,err:=recoverReleaseTransaction(path,func(m []spool.ReleasedBatch)error{
  if len(m)!=1||m[0]!=member{t.Fatal("recovered membership changed")};return nil
 })
 if err!=nil||got!=after{t.Fatalf("recovery failed: %v",err)}
 if _,err:=os.Stat(pendingReleasePath(path));!os.IsNotExist(err){t.Fatal("pending release not cleared")}
}
