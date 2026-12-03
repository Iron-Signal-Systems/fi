// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package usn

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

// SourceWriterPath identifies an FI durable writer. The retired dedicated-disk
// prototype used physical-volume isolation; first-release FI v1 instead requires
// protected native custody proof before any self-generated USN exclusion.
type SourceWriterPath struct {
	Name string
	Path string
}

// VerifyVolumeSourceStorageIsolation refuses source-to-custody feedback before
// any new USN source cursor, baseline, or processing worker is activated.
// Checked writer paths include ALL source-sensitive durable writers: raw
// capture, verified spool (including parent-derived generation/work dirs),
// processing state and telemetry, and sender transport staging.
func VerifyVolumeSourceStorageIsolation(value config.Config) error {
    if value.BoundedStorage.Configured(){
        _,err:=VerifyBoundedFreshSourcePlacement(value)
        return err
    }
    if value.Collector.USNMode=="volume-source-v1"{
        // Physical NTFS writer-placement preflight alone NEVER grants
        // FI-only exclusion. The collector separately validates live
        // native FILE_ID/DACL and journal continuity before any source
        // worker runs; sender independently verifies immutable custody.
        _,err:=VerifyFirstReleaseCustodyWriterVolume(value)
        return err
    }
    if value.Collector.USNMode!="" && value.Collector.USNMode!="legacy"{
        return fmt.Errorf("FI first-release source mode %q is not authorized",value.Collector.USNMode)
    }
    return nil
}


// VerifyFirstReleaseCustodyWriterVolume checks physical writer-volume placement without
// pretending that a volume GUID proves FI-exclusive NTFS directory ownership.
// FI v1 deliberately INCLUDES this volume in source capture; suppression must
// still be authorized per actual FILE_ID ancestry and signed source evidence.
func VerifyFirstReleaseCustodyWriterVolume(value config.Config)(string,error){
    return verifyFirstReleaseCustodyWriterVolume(value,sourceStorageVolumeGUID)
}
func verifyFirstReleaseCustodyWriterVolume(value config.Config,resolve sourceVolumeResolver)(string,error){
    if value.Collector.USNMode!="volume-source-v1"||
        value.Storage.CustodyRoot==""||resolve==nil{
        return "",errors.New("FI first-release source v1 requires explicit custody root and kernel NTFS volume resolver")
    }
    if !filepath.IsAbs(value.Storage.CustodyRoot){
        return "",errors.New("FI first-release source v1 custody root must be absolute")
    }
    root,err:=resolve(value.Storage.CustodyRoot)
    if err!=nil||root==""{
        return "",fmt.Errorf("FI first-release source v1 native custody-root volume unproven: %v",err)
    }
    root=strings.ToLower(root)
    if !strings.HasPrefix(root,`\\?\volume{`)||!strings.HasSuffix(root,`}\`){
        return "",errors.New("FI first-release source v1 native custody-root volume GUID invalid")
    }
    if value.Storage.Layout==config.IndependentStorageLayout {
        layout,err:=value.IndependentProducerLayout()
        if err!=nil{return "",err}
        source,err:=layout.Producer(ficustody.USNProducer)
        if err!=nil{return "",err}
        if !strings.EqualFold(value.Storage.USNCaptureDir,source.Capture){
            return "",errors.New("FI independent source capture path differs from installed custody")
        }
        // The kernel-root volume check is not a grant of exclusion.
        // The independent seed inspection separately checks every static
        // installed writer boundary and the native directory ancestry.
        volume,err:=resolve(source.Capture)
        if err!=nil||!strings.EqualFold(volume,root){
            return "",fmt.Errorf("FI independent capture volume differs from custody root: %v",err)
        }
        return root,nil
    }
    expected:=[]string{
        filepath.Join(value.Storage.CustodyRoot,"volumes"),
        filepath.Join(value.Storage.CustodyRoot,"spool"),
        filepath.Join(value.Storage.CustodyRoot,"stage"),
        filepath.Join(value.Storage.CustodyRoot,"state"),
    }
    for index,writer:=range fiSourceWriterPaths(value){
        if !filepath.IsAbs(writer.Path)||
            !strings.EqualFold(writer.Path,expected[index]){
            return "",fmt.Errorf("FI first-release source v1 writer %q is not inside its dedicated FI custody child directory",writer.Name)
        }
        volume,e:=resolve(writer.Path)
        if e!=nil||volume==""{
            return "",fmt.Errorf("FI first-release source v1 writer %q native volume unproven: %v",writer.Name,e)
        }
        if strings.ToLower(volume)!=root{
            return "",fmt.Errorf("FI first-release source v1 writer %q escaped physical custody volume",writer.Name)
        }
    }
    return root,nil
}

func fiSourceWriterPaths(value config.Config) []SourceWriterPath {
	return []SourceWriterPath{
		{Name: "raw USN capture custody", Path: value.Storage.USNCaptureDir},
		{Name: "verified spool and derived generation custody", Path: value.Storage.SpoolDir},
		{Name: "sender transport staging", Path: value.Storage.StageDir},
		{Name: "runtime state, receipts and telemetry", Path: value.Storage.StateDir},
	}
}

// DedicatedFICustodyVolumeGUID proves a SINGLE isolated FI writer volume by
// kernel-resolved identity. An alternate mount path does not create isolation.
// The caller must exclude that one volume from source capture and record the
// explicit gap; all other local NTFS volumes remain eligible for capture.
func DedicatedFICustodyVolumeGUID(value config.Config) (string, error) {
	return resolveDedicatedFICustodyVolume(fiSourceWriterPaths(value), sourceStorageVolumeGUID)
}

func resolveDedicatedFICustodyVolume(writers []SourceWriterPath, resolve sourceVolumeResolver) (string, error) {
	if len(writers) != 4 || resolve == nil {
		return "", errors.New("FI all-volume source requires four proven writers on one dedicated NTFS custody volume")
	}
	var custody string
	for _, writer := range writers {
		if writer.Name == "" || !filepath.IsAbs(writer.Path) {
			return "", fmt.Errorf("FI custody writer %q needs absolute path %q", writer.Name, writer.Path)
		}
		guid, err := resolve(writer.Path)
		if err != nil || guid == "" {
			return "", fmt.Errorf("FI custody volume for %q cannot be established: %v", writer.Name, err)
		}
		guid = strings.ToLower(guid)
		if !strings.HasPrefix(guid, `\\?\volume{`) || !strings.HasSuffix(guid, `}\`) {
			return "", fmt.Errorf("FI custody writer %q has unproven volume GUID %q", writer.Name, guid)
		}
		if custody == "" {
			custody = guid
		} else if custody != guid {
			return "", fmt.Errorf("FI all-volume USN capture has writers on multiple NTFS volumes: %q at %s differs from custody %s; refusing recursive feedback", writer.Name, guid, custody)
		}
	}
	return custody, nil
}

// VerifySourceWritersAgainstCapturedGUIDs enforces the same self-feedback
// prohibition for FISender. The GUIDs must come from its already-validated,
// original gMSA bootstrap witness; this path does not require FISender to
// obtain any read permission to the governed NTFS file trees.
func VerifySourceWritersAgainstCapturedGUIDs(sourceGUIDs []string, writers []SourceWriterPath) error {
    return verifySourceWritersAgainstCapturedGUIDs(sourceGUIDs,writers,sourceStorageVolumeGUID)
}

func verifySourceWritersAgainstCapturedGUIDs(sourceGUIDs []string, writers []SourceWriterPath,resolve sourceVolumeResolver) error {
    if len(sourceGUIDs)==0 || len(writers)==0 || resolve==nil {
        return errors.New("FI sender source storage isolation requires verified bootstrap volumes and durable writers")
    }
    captured:=make(map[string]struct{},len(sourceGUIDs))
    for _,id:=range sourceGUIDs {
        if !strings.HasPrefix(strings.ToLower(id),`\\?\volume{`) || !strings.HasSuffix(id,`}\`) {
            return fmt.Errorf("FI sender source storage isolation received untrusted NTFS GUID %q",id)
        }
        key:=strings.ToLower(id)
        if _,exists:=captured[key];exists{
            return errors.New("FI sender source storage isolation received duplicate source NTFS volume identity")
        }
        captured[key]=struct{}{}
    }
    for _,writer:=range writers {
        if writer.Name=="" || !filepath.IsAbs(writer.Path) {
            return fmt.Errorf("FI sender source writer %q requires an absolute directory: %q",writer.Name,writer.Path)
        }
        volume,err:=resolve(writer.Path)
        if err!=nil || volume=="" {
            return fmt.Errorf("FI sender could not resolve writer %q NTFS volume at %q: %v",writer.Name,writer.Path,err)
        }
        if _,exists:=captured[strings.ToLower(volume)];exists{
            return fmt.Errorf("FI VOLUME SOURCE FEEDBACK BLOCKED: sender writer %q at %q is on captured NTFS volume %s",writer.Name,writer.Path,volume)
        }
    }
    return nil
}

type sourceVolumeResolver func(string) (string, error)

// Identity comparison is by the actual resolved on-disk volume GUID, not drive
// letters or a string prefix. It also detects alternate mount paths and aliases.
func verifyVolumeSourceWriteIsolation(governedRoots []string, writers []SourceWriterPath, resolve sourceVolumeResolver) error {
	if len(governedRoots) == 0 || len(writers) == 0 || resolve == nil {
		return errors.New("FI original NTFS source isolation requires governed volumes and durable writer paths")
	}
	volumes := make(map[string]string, len(governedRoots))
	for _, root := range governedRoots {
		if !filepath.IsAbs(root) {
			return fmt.Errorf("FI volume source governed root must be absolute: %q", root)
		}
		id, err := resolve(root)
		if err != nil || strings.TrimSpace(id) == "" {
			return fmt.Errorf("resolve governed NTFS volume for %q: %v", root, err)
		}
		volumes[strings.ToLower(id)] = root
	}
	for _, writer := range writers {
		if writer.Name == "" || !filepath.IsAbs(writer.Path) {
			return fmt.Errorf("FI source writer %q requires an absolute durable directory: %q", writer.Name, writer.Path)
		}
		id, err := resolve(writer.Path)
		if err != nil || strings.TrimSpace(id) == "" {
			return fmt.Errorf("resolve FI source writer %q volume (%q): %v", writer.Name, writer.Path, err)
		}
		if governedRoot, captured := volumes[strings.ToLower(id)]; captured {
			return fmt.Errorf("FI VOLUME SOURCE FEEDBACK BLOCKED: %s at %q is on captured NTFS volume %s (governed root %q); durable FI writes would recapture their own USN events. Place all FI capture/spool/stage/state writers on an independently journaled, non-captured local volume; original source records must never be filtered or silently dropped",
				writer.Name, writer.Path, id, governedRoot)
		}
	}
	return nil
}

// sourceStorageVolumeGUID follows existing junctions/mount points via a real
// directory handle, then derives the NTFS volume GUID from the kernel handle.
// For a not-yet-created destination only an existing parent can prove a
// volume. Startup repeats the check after installer-created paths exist.
// Unknown storage, inaccessible paths, or non-local/non-NTFS volumes fail.
func sourceStorageVolumeGUID(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("FI source volume resolution requires absolute path %q", path)
	}
	probe := filepath.Clean(path)
	for {
		info, err := os.Stat(probe)
		if err == nil {
			if !info.IsDir() {
				return "", fmt.Errorf("FI source volume path %q is not a directory", probe)
			}
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("inspect FI source volume path %q: %w", probe, err)
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			return "", fmt.Errorf("no existing parent volume for %q", path)
		}
		probe = parent
	}
	wide, err := syscall.UTF16PtrFromString(probe)
	if err != nil {
		return "", err
	}
	handle, err := syscall.CreateFile(wide, 0x0080,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", fmt.Errorf("open actual FI NTFS storage volume for %q: %w", probe, err)
	}
	defer syscall.CloseHandle(handle)
	var fsName [32]uint16
	ok, _, callErr := procGetVolumeInformationByHandleW.Call(
		uintptr(handle), 0, 0, 0, 0, 0,
		uintptr(unsafe.Pointer(&fsName[0])), uintptr(len(fsName)))
	if ok == 0 {
		return "", fmt.Errorf("query FI storage filesystem %q: %w", probe, callErr)
	}
	if !strings.EqualFold(syscall.UTF16ToString(fsName[:]), "NTFS") {
		return "", fmt.Errorf("FI source storage %q requires a locally identified NTFS volume, not %q", probe, syscall.UTF16ToString(fsName[:]))
	}
	finalPath, err := finalVolumePath(handle)
	if err != nil {
		return "", fmt.Errorf("resolve FI source storage actual volume %q: %w", probe, err)
	}
	id, err := volumeGUIDFromFinalPath(finalPath)
	if err != nil {
		return "", fmt.Errorf("derive FI source storage NTFS volume GUID %q: %w", probe, err)
	}
	return strings.ToLower(id), nil
}
