// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import (
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/servicediag"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Iron-Signal-Systems/fi/go/internal/config"
)

const fiCollectorStartupRecordName = "service-runtime.jsonl"
const fiCollectorStartupTailLimit int64 = 4 << 20

type fiCollectorStartupRecord struct {
	Version    string `json:"version"`
	RecordKind string `json:"record_kind"`
	ObservedAt string `json:"observed_at"`
	Outcome    string `json:"outcome"`
	Error      string `json:"error"`
}

// Read ONLY the sealed, installed state directory after a failed SCM launch.
// This is diagnostics, not an acceptance gate or new source authority.
// The controller wraps this cause into its retained install record before
// the existing rollback removes FI program and custody directories.
func readFICollectorStartupFailureFromInstalledConfig(startedAt time.Time) (string, error) {
	value, _, err := config.LoadDefault()
	if err != nil {
		return "", fmt.Errorf("load installed FI configuration for startup evidence: %w", err)
	}
 if value.BoundedStorage.Configured(){return servicediag.LatestFailure("FICollector",startedAt)}
	return readFICollectorStartupFailureSince(value.Storage.StateDir, startedAt)
}

func readFICollectorStartupFailureSince(stateDir string, startedAt time.Time) (string, error) {
	if strings.TrimSpace(stateDir) == "" || !filepath.IsAbs(stateDir) {
		return "", errors.New("FICollector installed custody state path is missing or not absolute")
	}
	path := filepath.Join(stateDir, fiCollectorStartupRecordName)
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open FICollector protected startup journal %s: %w", path, err)
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil {
		return "", err
	}
	start := stat.Size() - fiCollectorStartupTailLimit
	if start < 0 {
		start = 0
	}
	raw := make([]byte, int(stat.Size()-start))
	n, err := file.ReadAt(raw, start)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	raw = raw[:n]
	if start != 0 {
		newline := bytes.IndexByte(raw, '\n')
		if newline < 0 {
			return "", errors.New("FICollector startup journal tail has no complete record")
		}
		raw = raw[newline+1:]
	}

	var newest time.Time
	var reason string
	for _, line := range bytes.Split(raw, []byte{'\n'}) {
		if len(line) == 0 || len(line) > 64<<10 {
			continue
		}
		var record fiCollectorStartupRecord
		if err := json.Unmarshal(line, &record); err != nil ||
			record.Version != "fi-service-runtime/0.1" ||
			record.RecordKind != "ServiceStartupFailed" ||
			record.Outcome != "Failed" ||
			strings.TrimSpace(record.Error) == "" {
			continue
		}
		observed, err := time.Parse(time.RFC3339Nano, record.ObservedAt)
		if err != nil || observed.Before(startedAt.Add(-2*time.Second)) ||
			observed.After(time.Now().UTC().Add(time.Minute)) ||
			(!newest.IsZero() && observed.Before(newest)) {
			continue
		}
		newest = observed
		reason = record.Error
	}
	if reason == "" {
		return "", fmt.Errorf("no matching FICollector startup failure record after %s in %s",
			startedAt.UTC().Format(time.RFC3339Nano), path)
	}
	reason = strings.NewReplacer("\n", " ", "\r", " ", "\x00", " ").Replace(reason)
	if len(reason) > 4096 {
		reason = reason[:4096] + "...(truncated)"
	}
	return reason, nil
}

// readFISenderStartupFailureFromInstalledConfig reports the actual terminal
// sender error if SCM activation fails. FI's sender error journal is durable,
// and must be read BEFORE rollback retains the custody directory. Never
// infer a cause from the 30-second SCM wait alone.
func readFISenderStartupFailureFromInstalledConfig(startedAt time.Time)(string,error){
    value,_,err:=config.LoadDefault()
    if err!=nil{return "",fmt.Errorf("load installed FI config for sender error: %w",err)}
    if value.BoundedStorage.Configured(){return servicediag.LatestFailure("FISender",startedAt)}
    return readFISenderStartupFailureSince(value.Storage.StateDir,startedAt)
}

func readFISenderStartupFailureSince(stateDir string,startedAt time.Time)(string,error){
    if strings.TrimSpace(stateDir)==""||!filepath.IsAbs(stateDir){
        return "",errors.New("FISender installed custody state path missing or not absolute")
    }
    path:=filepath.Join(stateDir,"sender-runtime-errors.jsonl")
    file,err:=os.Open(path)
    if err!=nil{return "",fmt.Errorf("open FI sender startup journal %s: %w",path,err)}
    defer file.Close()
    stat,err:=file.Stat();if err!=nil{return "",err}
    start:=stat.Size()-fiCollectorStartupTailLimit
    if start<0{start=0}
    raw:=make([]byte,int(stat.Size()-start))
    n,err:=file.ReadAt(raw,start)
    if err!=nil&&!errors.Is(err,io.EOF){return "",err}
    raw=raw[:n]
    if start!=0{
        idx:=bytes.IndexByte(raw,'\n')
        if idx<0{return "",errors.New("FI sender journal tail has no complete record")}
        raw=raw[idx+1:]
    }
    var latest time.Time
    var reason string
    for _,line:=range bytes.Split(raw,[]byte{'\n'}){
        if len(line)==0||len(line)>64<<10{continue}
        var record struct{
            RecordKind string `json:"record_kind"`
            Service string `json:"service"`
            Timestamp string `json:"timestamp"`
            Error string `json:"error"`
        }
        if err:=json.Unmarshal(line,&record);err!=nil||
           record.RecordKind!="SenderTerminalRuntimeError"||
           record.Service!="FISender"||strings.TrimSpace(record.Error)==""{continue}
        at,err:=time.Parse(time.RFC3339Nano,record.Timestamp)
        if err!=nil||at.Before(startedAt.Add(-2*time.Second))||
           at.After(time.Now().UTC().Add(time.Minute))||
           (!latest.IsZero()&&at.Before(latest)){continue}
        latest=at
        reason=record.Error
    }
    if reason==""{
        return "",fmt.Errorf("no FISender terminal error after %s in %s",
            startedAt.UTC().Format(time.RFC3339Nano),path)
    }
    reason=strings.NewReplacer("\n"," ","\r"," ","\x00"," ").Replace(reason)
    if len(reason)>4096{reason=reason[:4096]+"...(truncated)"}
    return reason,nil
}
