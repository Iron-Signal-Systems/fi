// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

// Package volumeinventory discovers Windows local volumes independently of
// FI governed-root configuration. Discovery is read-only: no USN journal
// creation, cursor mutation, access-control changes, or source bootstrap.
package volumeinventory

import (
    "context"
    "errors"
    "fmt"
    "strconv"
    "strings"
    "syscall"
    "unsafe"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/volumecoverage"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
)

const (
    maxVolumeNameChars=1024
    maxMountPathChars=32768
    driveRemovable=2
    driveFixed=3
    driveRemote=4
    fileIDInfoClass=18
    volumeFileReadAttributes=0x00000080 // FILE_READ_ATTRIBUTES, WinNT.h
)

var (
    volumeKernel32=syscall.NewLazyDLL("kernel32.dll")
    volumeFirst=volumeKernel32.NewProc("FindFirstVolumeW")
    volumeNext=volumeKernel32.NewProc("FindNextVolumeW")
    volumeClose=volumeKernel32.NewProc("FindVolumeClose")
    volumePaths=volumeKernel32.NewProc("GetVolumePathNamesForVolumeNameW")
    volumeFS=volumeKernel32.NewProc("GetVolumeInformationW")
    volumeDriveType=volumeKernel32.NewProc("GetDriveTypeW")
    volumeFileID=volumeKernel32.NewProc("GetFileInformationByHandleEx")
)

type nativeFileIDInfo struct {
    VolumeSerialNumber uint64
    FileID [16]byte
}

// Discover returns a complete host-volume inventory or a failure to
// enumerate. Per-volume query failures remain explicit entries, not an
// invented successful inventory. The caller MUST run volumecoverage.Build
// and preserve all gaps before considering the server covered.
func Discover(ctx context.Context)([]volumecoverage.DiscoveredVolume,error){
    if ctx==nil{return nil,errors.New("host volume discovery requires context")}
    if err:=ctx.Err();err!=nil{return nil,err}
    nameBuffer:=make([]uint16,maxVolumeNameChars)
    h,_,callErr:=volumeFirst.Call(
        uintptr(unsafe.Pointer(&nameBuffer[0])),
        uintptr(len(nameBuffer)),
    )
    if h==uintptr(syscall.InvalidHandle) {
        return nil,fmt.Errorf("FindFirstVolumeW cannot establish complete host inventory: %w",callErr)
    }
    defer volumeClose.Call(h)
    var inventory []volumecoverage.DiscoveredVolume
    for {
        if err:=ctx.Err();err!=nil{return nil,err}
        name:=syscall.UTF16ToString(nameBuffer)
        if !strings.HasPrefix(strings.ToLower(name),`\\?\volume{`)||
            !strings.HasSuffix(name,`}\`){
            return nil,fmt.Errorf("FindFirst/NextVolumeW returned malformed volume GUID path %q",name)
        }
        entry:=readVolume(ctx,name)
        inventory=append(inventory,entry)
        for i:=range nameBuffer{nameBuffer[i]=0}
        success,_,err:=volumeNext.Call(h,
            uintptr(unsafe.Pointer(&nameBuffer[0])),
            uintptr(len(nameBuffer)),
        )
        if success==0 {
            if errors.Is(err,syscall.Errno(18)){break} // ERROR_NO_MORE_FILES
            return nil,fmt.Errorf("FindNextVolumeW interrupted authoritative host inventory: %w",err)
        }
    }
    if len(inventory)==0{return nil,errors.New("Windows reported no host volumes")}
    return inventory,nil
}

func readVolume(ctx context.Context,root string)volumecoverage.DiscoveredVolume{
    item:=volumecoverage.DiscoveredVolume{NativeVolumeName:root}
    fail:=func(stage string,err error)volumecoverage.DiscoveredVolume{
        item.DiscoveryError=stage+": "+err.Error()
        return item
    }
    if err:=ctx.Err();err!=nil{return fail("discovery canceled",err)}
    name,err:=syscall.UTF16PtrFromString(root)
    if err!=nil{return fail("volume name",err)}
    kind,_,_:=volumeDriveType.Call(uintptr(unsafe.Pointer(name)))
    // Do not guess that an unknown or remote source is a local NTFS disk.
    switch kind {
    case driveFixed,driveRemovable:
        item.Local=true
    case driveRemote:
        item.Local=false
    default:
        return fail("GetDriveTypeW",fmt.Errorf("source drive type %d cannot be proven local",kind))
    }
    fs:=make([]uint16,128)
    ok,_,e:=volumeFS.Call(
        uintptr(unsafe.Pointer(name)),0,0,0,0,0,
        uintptr(unsafe.Pointer(&fs[0])),uintptr(len(fs)),
    )
    if ok==0{return fail("GetVolumeInformationW",e)}
    item.FileSystem=syscall.UTF16ToString(fs)
    paths,err:=getMountPaths(name)
    if err!=nil{return fail("GetVolumePathNamesForVolumeNameW",err)}
    item.MountPaths=paths
    if !strings.EqualFold(item.FileSystem,"NTFS"){return item}
    // The source identity MUST use FILE_ID_INFO's 64-bit volume serial,
    // matching FI's handle-based NTFS observations and raw USN anchors.
    opened,err:=syscall.CreateFile(name,volumeFileReadAttributes,
        syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
        nil,syscall.OPEN_EXISTING,
        syscall.FILE_FLAG_BACKUP_SEMANTICS|syscall.FILE_FLAG_OPEN_REPARSE_POINT,0)
    if err!=nil{return fail("CreateFile(volume root)",err)}
    defer syscall.CloseHandle(opened)
    var info nativeFileIDInfo
    ok,_,e=volumeFileID.Call(uintptr(opened),fileIDInfoClass,
        uintptr(unsafe.Pointer(&info)),unsafe.Sizeof(info))
    if ok==0{return fail("GetFileInformationByHandleEx(FileIdInfo)",e)}
    item.Identity=records.VolumeIdentity{
        MethodVersion:ntfs.IdentityMethodVersion,
        VolumeGUID:root,
        VolumeSerial:strconv.FormatUint(info.VolumeSerialNumber,10),
    }
    if err:=records.ValidateVolumeIdentity(item.Identity);err!=nil{
        return fail("FI native volume identity validation",err)
    }
    return item
}

func getMountPaths(volumeName *uint16)([]string,error){
    // Upper bound is deliberate; if Windows reports more aliases than can be
    // held safely, fail instead of truncating the inventory.
    names:=make([]uint16,maxMountPathChars)
    var required uint32
    ok,_,err:=volumePaths.Call(
        uintptr(unsafe.Pointer(volumeName)),
        uintptr(unsafe.Pointer(&names[0])),uintptr(len(names)),
        uintptr(unsafe.Pointer(&required)),
    )
    if ok==0{return nil,fmt.Errorf("mount path enumeration (required wchar=%d): %w",required,err)}
    if required>uint32(len(names)){return nil,errors.New("volume mount path list truncated")}
    return parseVolumeMountPaths(names),nil
}

// Windows' MULTI_SZ is a sequence of terminated UTF16 strings, with an
// additional terminal NUL. Do not discard second and subsequent aliases.
func parseVolumeMountPaths(value []uint16)[]string{
    var paths []string
    from:=0
    for i,ch:=range value{
        if ch!=0{continue}
        if i==from{break}
        paths=append(paths,syscall.UTF16ToString(value[from:i]))
        from=i+1
    }
    return paths
}
