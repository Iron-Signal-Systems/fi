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
func verifyServerBaselinePartition(runDir string,partition serverBaselinePartition,resumed bool)error{
    path:=filepath.Join(runDir,"scope-partition.json")
    raw,err:=os.ReadFile(path)
    if errors.Is(err,os.ErrNotExist)&&!resumed{
        return durableRootEvalJSON(path,partition)
    }
    if err!=nil{return fmt.Errorf("server baseline partition witness unavailable: %w",err)}
    var previous serverBaselinePartition
    dec:=json.NewDecoder(bytes.NewReader(raw))
    dec.DisallowUnknownFields()
    if err:=dec.Decode(&previous);err!=nil{return err}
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
