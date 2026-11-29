// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
    "bytes"
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "errors"
    "fmt"
    "io"
    "os"
    "path/filepath"
    "reflect"
    "strings"
    "syscall"
    "time"
    "unsafe"

    "github.com/Iron-Signal-Systems/fi/go/internal/config"
)

var procRootEvalReplaceFile=syscall.NewLazyDLL("kernel32.dll").NewProc("ReplaceFileW")

func approvedRootBaselineConfigUpdate(original []byte,root,date,completion string)([]byte,error){
    current,err:=config.Parse(bytes.NewReader(original))
    if err!=nil{return nil,fmt.Errorf("validate immutable FI config before baseline update: %w",err)}
    idx:=-1
    for i,path:=range current.GovernedRoots{
        if strings.EqualFold(path,root){idx=i;break}
    }
    if idx<0{return nil,fmt.Errorf("baseline completion root %q not governed",root)}
    parsedDate,err:=time.Parse(time.RFC3339,date)
    if err!=nil||!strings.HasSuffix(date,"Z")||!parsedDate.Equal(parsedDate.UTC()){
        return nil,errors.New("baseline completion requires original UTC RFC3339 time")
    }
    if !strings.HasPrefix(completion,"sha256:")||len(completion)!=71{
        return nil,errors.New("baseline completion must reference exact receipt SHA-256")
    }
    for _,ch:=range completion[7:]{
        if !(ch>='0'&&ch<='9') && !(ch>='a'&&ch<='f'){
            return nil,errors.New("baseline completion digest must be lowercase hex")
        }
    }
    meta:=current.RootBaselines[idx]
    eol:="\n"
    if bytes.Contains(original,[]byte("\r\n")){eol="\r\n"}
    // Old installed FI configs may have no baseline metadata at all.
    // Locate only the exact governed_root directive, without touching the
    // other roots or any operational setting. On completion, add the three
    // fields; on reevaluation, replace the three fields of this root only.
    header:="governed_root: "+meta.Root+eol
    if bytes.Count(original,[]byte(header))!=1{
        return nil,errors.New("target root directive is absent or ambiguous in on-disk fi.conf")
    }
    offset:=bytes.Index(original,[]byte(header))+len(header)
    remainder:=original[offset:]
    var block bytes.Buffer
    for len(remainder)>0{
        end:=bytes.IndexByte(remainder,'\n')
        if end<0{end=len(remainder)-1}
        line:=remainder[:end+1]
        trimmed:=strings.TrimSpace(string(line))
        if strings.HasPrefix(trimmed,"governed_root:")||strings.Contains(trimmed," = "){
            break
        }
        key,_,hasColon:=strings.Cut(trimmed,":")
        switch {
        case hasColon&&(key=="baseline"||key=="baselineDate"||key=="baselineCompletion"):
            // Replace only this root's three known status fields.
        default:
            block.Write(line) // preserve all comments and blank lines.
        }
        remainder=remainder[len(line):]
    }
    metadata:= "  baseline: true"+eol+
        "  baselineDate: "+date+eol+
        "  baselineCompletion: "+completion+eol
    encoded:=make([]byte,0,len(original)+len(metadata))
    encoded=append(encoded,original[:offset]...)
    encoded=append(encoded,metadata...)
    encoded=append(encoded,block.Bytes()...)
    encoded=append(encoded,remainder...)
    updated,err:=config.Parse(bytes.NewReader(encoded))
    if err!=nil{return nil,fmt.Errorf("candidate FI baseline config rejected: %w",err)}
    current.RootBaselines[idx]=config.GovernedRootBaseline{
        Root:meta.Root,Baseline:true,
        BaselineDate:date,BaselineCompletion:completion,
    }
    if !reflect.DeepEqual(current,updated){
        return nil,errors.New("baseline update changed non-baseline configuration authority")
    }
    return encoded,nil
}

// Reconciliation is an independent, audited CONFIG mutation. It occurs only
// after the one-shot evaluator durably finalized and verified all batch
// manifests. A wrong receipt, changed source config, or Windows ACL failure
// leaves baseline=false; USN/SMB service availability is NEVER affected.
func reconcileCompletedRootEvaluation(configPath,root,receiptPath,date,completion string)error{
    if !filepath.IsAbs(configPath)||!filepath.IsAbs(receiptPath){
        return errors.New("root evaluation receipt and config paths must be absolute")
    }
    rawReceipt,err:=os.ReadFile(receiptPath)
    if err!=nil{return err}
    digest:=sha256.Sum256(rawReceipt)
    if "sha256:"+hex.EncodeToString(digest[:])!=completion{
        return errors.New("root evaluation completion SHA-256 does not match persisted receipt")
    }
    var receipt map[string]json.RawMessage
    if err:=json.Unmarshal(rawReceipt,&receipt);err!=nil{return err}
    var status,observedRoot,finished string
    for _,entry:=range []struct{key string;dest *string}{
        {"outcome",&status},{"root",&observedRoot},{"finished_utc",&finished},
    }{
        if err:=json.Unmarshal(receipt[entry.key],entry.dest);err!=nil{return fmt.Errorf("baseline receipt lacks %s: %w",entry.key,err)}
    }
    if status!="TraversalCompleted"||!strings.EqualFold(observedRoot,root)||finished!=date{
        return errors.New("baseline receipt has incomplete outcome, wrong root or different completion time")
    }
    lock,err:=acquireRootEvaluationMutex("config")
    if err!=nil{return err}
    defer lock()
    name,err:=syscall.UTF16PtrFromString(configPath)
    if err!=nil{return err}
    // A read handle without FILE_SHARE_WRITE blocks concurrent writers. The
    // FILE_SHARE_DELETE right permits ReplaceFileW while preserving original
    // file security. Another editor holding conflicting sharing blocks us.
    handle,err:=syscall.CreateFile(name,syscall.GENERIC_READ,
        syscall.FILE_SHARE_READ|syscall.FILE_SHARE_DELETE,nil,
        syscall.OPEN_EXISTING,syscall.FILE_ATTRIBUTE_NORMAL,0)
    if err!=nil{return fmt.Errorf("exclusive baseline config authority: %w",err)}
    file:=os.NewFile(uintptr(handle),"fi-conf-under-update")
    if file==nil{syscall.CloseHandle(handle);return errors.New("FI config handle unavailable")}
    defer file.Close()
    original,err:=io.ReadAll(io.LimitReader(file,1<<20))
    if err!=nil{return err}
    modified,err:=approvedRootBaselineConfigUpdate(original,root,date,completion)
    if err!=nil{return err}
    stage,err:=os.CreateTemp(filepath.Dir(configPath),".fi-root-eval-config-*.tmp")
    if err!=nil{return err}
    stageName:=stage.Name()
    defer os.Remove(stageName)
    if _,err:=stage.Write(modified);err!=nil{_ =stage.Close();return err}
    if err:=stage.Sync();err!=nil{_ =stage.Close();return err}
    if err:=stage.Close();err!=nil{return err}
    // Every root evaluation keeps its own original-config backup. Multiple
    // governed roots can legitimately finish on the same UTC day.
    backup:=configPath+".pre-root-eval-"+strings.TrimSuffix(filepath.Base(receiptPath),".json")+".bak"
    if _,err:=os.Lstat(backup);err==nil{
        return errors.New("protected baseline config backup already exists; refuse replacement")
    }else if !errors.Is(err,os.ErrNotExist){return err}
    destination,err:=syscall.UTF16PtrFromString(configPath)
    if err!=nil{return err}
    replacement,err:=syscall.UTF16PtrFromString(stageName)
    if err!=nil{return err}
    saved,err:=syscall.UTF16PtrFromString(backup)
    if err!=nil{return err}
    success,_,callErr:=procRootEvalReplaceFile.Call(uintptr(unsafe.Pointer(destination)),
        uintptr(unsafe.Pointer(replacement)),uintptr(unsafe.Pointer(saved)),0,0,0)
    if success==0{
        return fmt.Errorf("atomic Windows ReplaceFileW baseline config update failed (original unchanged): %w",callErr)
    }
    // The old configuration remains as an audit backup. Verify the new one
    // with the SAME authoritative parser; don't treat a successful rename as
    // proof the baseline metadata persisted correctly.
    onDisk,err:=os.ReadFile(configPath)
    if err!=nil{return err}
    if !bytes.Equal(onDisk,modified){
        return errors.New("FI baseline metadata readback differs from committed config")
    }
    return nil
}
