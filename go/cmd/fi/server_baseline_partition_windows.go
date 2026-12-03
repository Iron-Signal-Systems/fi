// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
    "bytes"
    "context"
    "encoding/json"
    "errors"
    "fmt"
    "io"
    "os"
    "path/filepath"
    "reflect"
    "sort"
    "strings"

    "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
)

type serverBaselinePartition struct {
    Version string `json:"version"`
    Server ntfs.BaselineNamespace `json:"server"`
    Governed []ntfs.BaselineNamespace `json:"governed"`
    Delegated []string `json:"delegated"`
}

func resolveServerBaselinePartition(ctx context.Context,root string,governed []string)(serverBaselinePartition,error){
    server,err:=ntfs.ResolveBaselineNamespace(ctx,root)
    if err!=nil{return serverBaselinePartition{},err}
    result:=serverBaselinePartition{Version:"fi-server-baseline-partition/1",Server:server,
        Governed:[]ntfs.BaselineNamespace{},Delegated:[]string{}}
    paths:=append([]string(nil),governed...)
    sort.Strings(paths)
    for _,path:=range paths{
        bound,err:=ntfs.ResolveBaselineNamespace(ctx,path)
        if err!=nil{return serverBaselinePartition{},fmt.Errorf("governed ownership cannot be proven for %q: %w",path,err)}
        projected,intersects,err:=ntfs.ProjectBaselineNamespace(server,bound)
        if err!=nil{return serverBaselinePartition{},err}
        if !intersects{continue}
        result.Governed=append(result.Governed,bound)
        result.Delegated=append(result.Delegated,projected)
    }
    return result,nil
}

// Freeze the native ownership mapping alongside the original durable attempt.
// An old checkpoint without this witness is not compatible with the changed
// coverage contract. An interrupted scan must not silently change its scope.
func verifyServerBaselinePartition(runDir string,partition serverBaselinePartition)error{
 return verifyServerBaselinePartitionContext(context.Background(),runDir,partition)
}
func verifyServerBaselinePartitionContext(ctx context.Context,runDir string,partition serverBaselinePartition)error{
 if l,ok:=baselineLaneFromContext(ctx);ok&&!baselineStateContains(l.state,runDir){return errors.New("partition witness outside admitted baseline lane")}
    path:=filepath.Join(runDir,"scope-partition.json")
    raw,err:=os.ReadFile(path)
    if errors.Is(err,os.ErrNotExist){
        // A crash after creating the attempt but before initializing the
        // queue is safe to resume. Never retrofit ownership into a queue
        // with any existing checkpoint or work/catalog bytes.
        for _,name:=range []string{"progress.json","tasks.jsonl","manifests.jsonl"}{
            if _,statErr:=os.Lstat(filepath.Join(runDir,name));statErr==nil{
                return errors.New("existing server baseline lacks native partition witness; fresh evaluation required")
            }else if !errors.Is(statErr,os.ErrNotExist){return statErr}
        }
        if err:=os.MkdirAll(runDir,0700);err!=nil{return err}
        return writeBaselineMetadata(ctx,path,partition)
    }
    if err!=nil{return fmt.Errorf("server baseline partition witness unavailable: %w",err)}
    var previous serverBaselinePartition
    dec:=json.NewDecoder(bytes.NewReader(raw))
    dec.DisallowUnknownFields()
    if err:=dec.Decode(&previous);err!=nil{return err}
    if err:=dec.Decode(new(any));err!=io.EOF{return errors.New("server baseline partition has trailing data")}
    if !reflect.DeepEqual(previous,partition){
        return errors.New("server baseline native ownership changed; explicit new run required")
    }
    return nil
}

// Projected names come from native handle-resolved UTF-16 paths and the exact
// representative traversal root. Match component boundaries, not a case-folded
// text prefix (NTFS directories can have case-sensitive names).
func delegatedGovernedNamespace(path string,delegated []string)bool{
    current:=strings.TrimRight(filepath.Clean(path),`\`)
    for _,root:=range delegated{
        base:=strings.TrimRight(filepath.Clean(root),`\`)
        if current==base||strings.HasPrefix(current,base+`\`){return true}
    }
    return false
}
