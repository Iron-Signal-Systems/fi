// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

// Package ficustody defines the single-root, per-volume Windows FI custody
// directory layout. This is STRUCTURAL validation, not USN exclusion authority.
// Windows must independently verify directory/file IDs, volume GUIDs, reparse
// points and a durable exclusion witness before filtering any journal record.
package ficustody

import (
    "errors"
    "fmt"
    "strings"
)

type Layout struct {
    Root string
    Volumes string
    Spool string
    Stage string
    State string
}

// NewWindowsLayout defines one configurable physical storage root per host.
// Volume queues are logically isolated underneath Volumes; they do not require
// separate NTFS partitions. Native NTFS identity validation remains mandatory.
func NewWindowsLayout(root string)(Layout,error){
    normalized,err:=normalizeWindowsDirectory(root)
    if err!=nil{return Layout{},err}
    return Layout{
        Root:normalized, Volumes:normalized+`\\volumes`,
        Spool:normalized+`\\spool`, Stage:normalized+`\\stage`,
        State:normalized+`\\state`,
    },nil
}

// VolumeUSNQueue returns the queue and cursor directory for exactly one
// immutable source-volume scope ID. Never use a user-controlled path fragment.
func (l Layout) VolumeUSNQueue(scopeID string)(string,error){
    if l.Volumes=="" || !strings.HasPrefix(scopeID,"volume-") ||
        len(scopeID)!=len("volume-")+32 {
        return "",errors.New("invalid FI volume source scope or missing custody layout")
    }
    for _,c:=range scopeID[len("volume-"):]{
        if (c<'0'||c>'9')&&(c<'a'||c>'f'){
            return "",fmt.Errorf("invalid FI volume scope ID %q",scopeID)
        }
    }
    return l.Volumes+`\\`+scopeID+`\\usn`,nil
}

// VerifyConfiguredWriters checks the intended directory layout before native
// checks. It is deliberately not authorization to exclude USN events:
// junctions, aliases and replaced directory IDs require kernel verification.
func (l Layout) VerifyConfiguredWriters(captureRoot,spool,stage,state string)error{
    entries:=[]struct{name,path,want string}{
        {"original USN capture",captureRoot,l.Volumes},
        {"FI spool",spool,l.Spool},
        {"sender stage",stage,l.Stage},
        {"FI state and receipts",state,l.State},
    }
    for _,entry:=range entries{
        got,err:=normalizeWindowsDirectory(entry.path)
        if err!=nil{return fmt.Errorf("%s: %w",entry.name,err)}
        if !strings.EqualFold(got,entry.want){
            return fmt.Errorf("%s must be %q under the same FI custody root; found %q",
                entry.name,entry.want,got)
        }
    }
    return nil
}

func normalizeWindowsDirectory(path string)(string,error){
    if len(path)<4 || !isDriveLetter(path[0]) || path[1]!=':' || path[2]!='\\' ||
        path[3]=='\\' || strings.Contains(path,"/"){
        return "",fmt.Errorf("FI custody requires a local, absolute Windows directory under a drive letter: %q",path)
    }
    path=strings.TrimRight(path,`\\`)
    if len(path)<4{return "",errors.New("FI custody root cannot be a drive root")}
    components:=strings.Split(path[3:],`\\`)
    for _,part:=range components{
        if part==""||part=="."||part==".."||strings.TrimRight(part," .")!=part{
            return "",fmt.Errorf("invalid or ambiguous FI custody directory component %q",part)
        }
        for _,ch:=range part{
            if ch<32||strings.ContainsRune(`<>:"|?*`,ch){
                return "",fmt.Errorf("unsafe FI custody directory component %q",part)
            }
        }
    }
    return strings.ToUpper(path[:1])+path[1:],nil
}

func isDriveLetter(c byte)bool{
    return (c>='A'&&c<='Z')||(c>='a'&&c<='z')
}
