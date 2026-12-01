// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestApproval2CollectorStartupFailureCapturedBeforeRollback(t *testing.T) {
	root := t.TempDir()
	now := time.Now().UTC()
	type record struct {
		Version string `json:"version"`
		RecordKind string `json:"record_kind"`
		ObservedAt string `json:"observed_at"`
		Outcome string `json:"outcome"`
		Error string `json:"error"`
	}
	makeRecord := func(at time.Time, kind, reason string) []byte {
		b,err := json.Marshal(record{
			Version:"fi-service-runtime/0.1",
			RecordKind:kind,
			ObservedAt:at.UTC().Format(time.RFC3339Nano),
			Outcome:"Failed",
			Error:reason,
		})
		if err!=nil {t.Fatal(err)}
		return append(b,'\n')
	}
	log := append(makeRecord(now.Add(-time.Hour), "ServiceStartupFailed", "stale error"),
		makeRecord(now.Add(time.Millisecond), "ServiceStartupFailed",
			"native-source-startup: original USN bootstrap rejected; physical journal has changed")...)
	log = append(log, makeRecord(now.Add(2*time.Millisecond), "ServiceStarted", "not a failure")...)
	if err:=os.WriteFile(filepath.Join(root,fiCollectorStartupRecordName),log,0600);err!=nil{
		t.Fatal(err)
	}
	got,err:=readFICollectorStartupFailureSince(root,now)
	if err!=nil {t.Fatalf("failed to read protected journal before install rollback: %v",err)}
	if !strings.Contains(got,"native-source-startup: original USN bootstrap rejected") ||
		strings.Contains(got,"stale error"){
		t.Fatalf("FI install lost the actual collector startup error: %q",got)
	}
	_,err=readFICollectorStartupFailureSince(root,now.Add(time.Minute))
	if err==nil {t.Fatal("accepted stale startup diagnosis from a prior attempt")}
}

func TestApproval2CollectorStartupFailureAbsentOrUntrustedJournalFailsClosed(t *testing.T) {
	root:=t.TempDir()
	_,err:=readFICollectorStartupFailureSince(root,time.Now())
	if !os.IsNotExist(err) && err==nil {
		t.Fatal("missing FI startup journal incorrectly claimed a diagnosis")
	}
}

func TestApproval2SenderStartupFailureCapturedBeforeRollback(t *testing.T){
    root:=t.TempDir()
    now:=time.Now().UTC()
    type record struct{
        RecordKind string `json:"record_kind"`
        Service string `json:"service"`
        Timestamp string `json:"timestamp"`
        Error string `json:"error"`
    }
    encode:=func(at time.Time,kind,reason string)[]byte{
        raw,err:=json.Marshal(record{RecordKind:kind,Service:"FISender",
            Timestamp:at.UTC().Format(time.RFC3339Nano),Error:reason})
        if err!=nil{t.Fatal(err)}
        return append(raw,'\n')
    }
    raw:=append(encode(now.Add(-time.Hour),"SenderTerminalRuntimeError","stale failure"),
        encode(now.Add(time.Millisecond),"SenderTerminalRuntimeError",
            "FI generation rollover fail-stopped: freeze FI active spool generation: sharing violation")...)
    raw=append(raw,encode(now.Add(2*time.Millisecond),"SenderStarted","not a failure")...)
    if err:=os.WriteFile(filepath.Join(root,"sender-runtime-errors.jsonl"),raw,0600);err!=nil{t.Fatal(err)}
    got,err:=readFISenderStartupFailureSince(root,now)
    if err!=nil{t.Fatal(err)}
    if !strings.Contains(got,"freeze FI active spool generation")||strings.Contains(got,"stale failure"){
        t.Fatalf("installer suppressed the actual FISender startup error: %q",got)
    }
    if _,err:=readFISenderStartupFailureSince(root,now.Add(time.Minute));err==nil{
        t.Fatal("accepted stale FISender startup diagnosis")
    }
}
