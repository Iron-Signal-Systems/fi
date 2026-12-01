// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ntfs

import (
    "context"
    "encoding/base64"
    "encoding/binary"
    "errors"
    "path/filepath"
    "strings"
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

// ProjectBaselineNamespace maps an independently verified governed directory
// into the server traversal's chosen mount alias. A different physical volume
// does not intersect this traversal. A same-volume but unprovable relationship
// is an error, not permission to silently collect both scopes.
func ProjectBaselineNamespace(server,governed BaselineNamespace)(string,bool,error){
    if !strings.EqualFold(server.Volume.VolumeGUID,governed.Volume.VolumeGUID){
        return "",false,nil
    }
    if server.Volume!=governed.Volume{return "",false,errors.New("baseline namespace volume identity conflict")}
    parent,err:=decodeBaselineNamespacePath(server.ResolvedUTF16LEBase64URL)
    if err!=nil{return "",false,err}
    child,err:=decodeBaselineNamespacePath(governed.ResolvedUTF16LEBase64URL)
    if err!=nil{return "",false,err}
    if !pathContainedBy(parent,child){
        return "",false,errors.New("same-volume governed namespace not contained by authoritative traversal root")
    }
    if equalUTF16(parent,child){
        if server.Object!=governed.Object{return "",false,errors.New("same baseline path has different native object identities")}
        return server.Requested,true,nil
    }
    suffix:=syscall.UTF16ToString(child[len(parent)+1:])
    projected:=filepath.Join(server.Requested,suffix)
    // Refuse lossy conversions; a routing decision is never inferred from
    // a replacement character or a normalization that changes source names.
    exact,err:=syscall.UTF16FromString(suffix)
    if err!=nil||!equalUTF16(exact[:len(exact)-1],child[len(parent)+1:]){
        return "",false,errors.New("baseline namespace projection cannot preserve exact native name")
    }
    return projected,true,nil
}

func decodeBaselineNamespacePath(s string)([]uint16,error){
        data,err:=base64.RawURLEncoding.DecodeString(s)
        if err!=nil||len(data)==0||len(data)%2!=0{return nil,errors.New("invalid baseline namespace UTF-16 path")}
        units:=make([]uint16,len(data)/2)
        for i:=range units{units[i]=binary.LittleEndian.Uint16(data[i*2:])}
        return trimTrailingSeparators(units),nil
}


// ContainsObservation uses the native volume and handle-derived path, never
// the requested pathname, to identify observations that have moved into a
// delegated governed namespace during a server scan.
func (root BaselineNamespace) ContainsObservation(observation Observation)(bool,error){
    if !strings.EqualFold(root.Volume.VolumeGUID,observation.VolumeIdentity.VolumeGUID){return false,nil}
    if root.Volume!=observation.VolumeIdentity{return false,errors.New("observed native volume identity conflicts with governed namespace")}
    parent,err:=decodeBaselineNamespacePath(root.ResolvedUTF16LEBase64URL)
    if err!=nil{return false,err}
    child,err:=decodeBaselineNamespacePath(observation.PathBinding.ResolvedPathUTF16LEBase64URL)
    if err!=nil{return false,err}
    return pathContainedBy(parent,child),nil
}
