// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ntfs

import (
    "context"
    "fmt"
    "syscall"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

// BaselineNamespace is a read-only native binding of an exact configured
// directory. No SACL read, content hash, or evidence publication is required
// to establish collection routing. Volume GUID paths resolve mount aliases.
type BaselineNamespace struct {
    Requested string `json:"requested"`
    ResolvedUTF16LEBase64URL string `json:"resolved_utf16le_base64url"`
    Volume records.VolumeIdentity `json:"volume"`
    Object records.NTFSObjectIdentity `json:"object"`
}

func ResolveBaselineNamespace(ctx context.Context,path string)(BaselineNamespace,error){
    if err:=validateContext(ctx);err!=nil{return BaselineNamespace{},err}
    units,err:=syscall.UTF16FromString(path)
    if err!=nil{return BaselineNamespace{},err}
    units=units[:len(units)-1]
    if err:=validateLocalAbsolutePath(units);err!=nil{return BaselineNamespace{},err}
    root,err:=openGovernedRoot("baseline-namespace-routing",units)
    if err!=nil{return BaselineNamespace{},fmt.Errorf("resolve native baseline namespace %q: %w",path,err)}
    defer syscall.CloseHandle(root.handle)
    return BaselineNamespace{Requested:path,ResolvedUTF16LEBase64URL:utf16LEBase64URL(root.finalPath),
        Volume:root.volumeIdentity,Object:root.objectIdentity},nil
}
