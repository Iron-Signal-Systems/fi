// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package ntfs

import (
	"context"
	"errors"
	"strings"
	"syscall"

	"github.com/Iron-Signal-Systems/fi/go/internal/records"
)

// governedRootContext is the already-open, already-proven governed-root state
// shared by collection entry points. Keeping the root handle open lets the
// collection core reason from handles instead of reopening/trusting text paths.
type governedRootContext struct {
	scopeID        string
	requestedPath  []uint16
	handle         syscall.Handle
	state          nativeState
	finalPath      []uint16
	volumeGUID     string
	volumeIdentity records.VolumeIdentity
	objectIdentity records.NTFSObjectIdentity
}

// CollectPath collects one governed local NTFS object and, for a regular file,
// its unnamed/default $DATA content hashes before returning.
//
// governedRoot is the authorized collection boundary and must resolve to a
// non-reparse NTFS directory. targetPath must identify the base NTFS object
// inside that root; named-stream paths are rejected because FI enumerates
// ADS/streams from the opened base object.
//
// The function returns a complete or explicitly partial Observation. Fatal
// failures return an error instead of manufacturing a successful record.
func CollectPath(ctx context.Context, scopeID string, governedRoot string, targetPath string) (Observation, error) {
	rootUnits, err := syscall.UTF16FromString(governedRoot)
	if err != nil {
		return Observation{}, &Error{Stage: StageValidatePath, Op: "UTF16FromString(GovernedRoot)", Err: err}
	}
	targetUnits, err := syscall.UTF16FromString(targetPath)
	if err != nil {
		return Observation{}, &Error{Stage: StageValidatePath, Op: "UTF16FromString(Target)", Err: err}
	}

	// UTF16FromString includes the terminating NUL. CollectUTF16 works with the
	// path itself and adds a NUL only when calling Windows.
	return CollectUTF16(
		ctx,
		scopeID,
		rootUnits[:len(rootUnits)-1],
		targetUnits[:len(targetUnits)-1],
	)
}

// CollectUTF16 validates caller paths, opens the governed root and target, and
// then delegates the structural NTFS observation and integrated content hashing
// while those original handles remain open.
func CollectUTF16(ctx context.Context, scopeID string, governedRoot []uint16, targetPath []uint16) (Observation, error) {
 return CollectUTF16WithSACLReader(ctx,scopeID,governedRoot,targetPath,defaultSACLDescriptorReader)
}

// An independent server-baseline worker can provide its separate authorized
// broker read, without weakening the governed root's normal SACL boundary.
func CollectPathWithSACLReader(ctx context.Context,scopeID,root,path string,
 readSACL SACLDescriptorReader)(Observation,error){
 rootUnits,err:=syscall.UTF16FromString(root)
 if err!=nil{return Observation{},err}
 targetUnits,err:=syscall.UTF16FromString(path)
 if err!=nil{return Observation{},err}
 return CollectUTF16WithSACLReader(ctx,scopeID,rootUnits[:len(rootUnits)-1],
  targetUnits[:len(targetUnits)-1],readSACL)
}

func CollectUTF16WithSACLReader(ctx context.Context,scopeID string,governedRoot,targetPath []uint16,
 readSACL SACLDescriptorReader)(Observation,error){
 if readSACL==nil{return Observation{},errors.New("FI scoped NTFS collection requires SACL reader")}
	if scopeID == "" {
		return Observation{}, &Error{Stage: StageGovernedRoot, Op: "ValidateScope", Err: ErrScopeRequired}
	}
	if err := validateContext(ctx); err != nil {
		return Observation{}, err
	}
	if err := validateLocalAbsolutePath(governedRoot); err != nil {
		return Observation{}, &Error{Stage: StageGovernedRoot, Op: "ValidatePath", Err: err}
	}
	if err := validateLocalAbsolutePath(targetPath); err != nil {
		return Observation{}, &Error{Stage: StageValidatePath, Op: "ValidatePath", Err: err}
	}

	root, err := openGovernedRoot(scopeID, governedRoot)
	if err != nil {
		return Observation{}, err
	}
	defer syscall.CloseHandle(root.handle)

	targetHandle, err := openPath(nulTerminate(targetPath))
	if err != nil {
		return Observation{}, &Error{Stage: StageOpen, Op: "CreateFileW", Err: err}
	}
	defer syscall.CloseHandle(targetHandle)

	return collectOpenedTargetWithContentHashesAndSACLReader(
		ctx,root,CollectionEntryPath,targetPath,targetHandle,nil,readSACL,
	)
}

// CollectFileReference collects one governed NTFS object by FI object identity
// and, for a regular file, its unnamed/default $DATA content hashes before
// returning.
//
// The governed root is still supplied as an authorized path so FI can establish
// and continuously revalidate the collection boundary. The target itself is
// opened with OpenFileById using the root handle as the volume hint. FI verifies
// the opened handle still matches the requested record/sequence identity and is
// currently contained by the governed root before accepting the observation.
//
// This is the entry point used for normal USN-triggered re-observation by
// FICollector. SACL collection uses the existing FIUSNReader boundary.
func CollectFileReference(
	ctx context.Context,
	scopeID string,
	governedRoot string,
	objectIdentity records.NTFSObjectIdentity,
) (Observation, error) {
	return CollectFileReferenceWithSACLReader(
		ctx,
		scopeID,
		governedRoot,
		objectIdentity,
		defaultSACLDescriptorReader,
	)
}

// CollectFileReferenceWithSACLReader performs the same exact NTFS File-ID
// collection as CollectFileReference while allowing the caller to supply the
// bounded SACL-reading authority.
//
// This entry point exists so another trusted local FI component can reuse the
// exact NTFS observation engine without being forced through FIUSNReader for
// SACL acquisition. It does not weaken governed-root, object-identity,
// containment, content, or consistency validation.
func CollectFileReferenceWithSACLReader(
	ctx context.Context,
	scopeID string,
	governedRoot string,
	objectIdentity records.NTFSObjectIdentity,
	readSACL SACLDescriptorReader,
) (Observation, error) {
	if scopeID == "" {
		return Observation{}, &Error{Stage: StageGovernedRoot, Op: "ValidateScope", Err: ErrScopeRequired}
	}
	if err := validateContext(ctx); err != nil {
		return Observation{}, err
	}
	if objectIdentity.MethodVersion != IdentityMethodVersion {
		return Observation{}, &Error{Stage: StageIdentity, Op: "ValidateIdentityMethod", Err: ErrUnsupportedIdentityMethod}
	}
	if err := records.ValidateNTFSObjectIdentity(objectIdentity); err != nil {
		return Observation{}, &Error{Stage: StageIdentity, Op: "ValidateObjectIdentity", Err: err}
	}

	rootUnits, err := syscall.UTF16FromString(governedRoot)
	if err != nil {
		return Observation{}, &Error{Stage: StageValidatePath, Op: "UTF16FromString(GovernedRoot)", Err: err}
	}
	rootPath := rootUnits[:len(rootUnits)-1]
	if err := validateLocalAbsolutePath(rootPath); err != nil {
		return Observation{}, &Error{Stage: StageGovernedRoot, Op: "ValidatePath", Err: err}
	}

	root, err := openGovernedRoot(scopeID, rootPath)
	if err != nil {
		return Observation{}, err
	}
	defer syscall.CloseHandle(root.handle)

	targetHandle, err := openFileByObjectIdentity(root.handle, objectIdentity)
	if err != nil {
		return Observation{}, &Error{Stage: StageOpen, Op: "OpenFileById", Err: err}
	}
	defer syscall.CloseHandle(targetHandle)

	return collectOpenedTargetWithContentHashesAndSACLReader(
		ctx,
		root,
		CollectionEntryNTFSFileID,
		nil,
		targetHandle,
		&objectIdentity,
		readSACL,
	)
}

func openGovernedRoot(scopeID string, governedRoot []uint16) (governedRootContext, error) {
	rootHandle, err := openPath(nulTerminate(governedRoot))
	if err != nil {
		return governedRootContext{}, &Error{Stage: StageGovernedRoot, Op: "CreateFileW", Err: err}
	}
	closeOnError := true
	defer func() {
		if closeOnError {
			syscall.CloseHandle(rootHandle)
		}
	}()

	rootFileSystem, err := queryVolume(rootHandle)
	if err != nil {
		return governedRootContext{}, &Error{Stage: StageGovernedRoot, Op: "GetVolumeInformationByHandleW", Err: err}
	}
	if !strings.EqualFold(rootFileSystem, "NTFS") {
		return governedRootContext{}, &Error{Stage: StageGovernedRoot, Op: "VerifyNTFS", Err: ErrNotNTFS}
	}

	rootState, err := queryNativeState(rootHandle)
	if err != nil {
		return governedRootContext{}, err
	}
	if rootState.Standard.Directory == 0 && rootState.Basic.FileAttributes&fileAttributeDirectory == 0 {
		return governedRootContext{}, &Error{Stage: StageGovernedRoot, Op: "VerifyDirectory", Err: ErrGovernedRootNotDirectory}
	}
	if rootState.Basic.FileAttributes&fileAttributeReparse != 0 {
		return governedRootContext{}, &Error{Stage: StageGovernedRoot, Op: "RejectReparseRoot", Err: ErrGovernedRootReparse}
	}

	rootFinalPath, err := finalVolumePath(rootHandle)
	if err != nil {
		return governedRootContext{}, &Error{Stage: StageGovernedRoot, Op: "GetFinalPathNameByHandleW", Err: err}
	}
	rootVolumeGUID, err := volumeGUIDFromFinalPath(rootFinalPath)
	if err != nil {
		return governedRootContext{}, &Error{Stage: StageGovernedRoot, Op: "ParseVolumeGUID", Err: err}
	}

	rootVolumeIdentity, rootObjectIdentity, err := buildObjectIdentity(
		rootState.ID.VolumeSerialNumber,
		rootState.ID.FileID,
	)
	if err != nil {
		return governedRootContext{}, &Error{Stage: StageGovernedRoot, Op: "DecodeNTFSFileID", Err: err}
	}
	rootVolumeIdentity.VolumeGUID = rootVolumeGUID

	closeOnError = false
	return governedRootContext{
		scopeID:        scopeID,
		requestedPath:  append([]uint16(nil), governedRoot...),
		handle:         rootHandle,
		state:          rootState,
		finalPath:      rootFinalPath,
		volumeGUID:     rootVolumeGUID,
		volumeIdentity: rootVolumeIdentity,
		objectIdentity: rootObjectIdentity,
	}, nil
}

func validateContext(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
		return nil
	}
}

func nulTerminate(path []uint16) []uint16 {
	return append(append([]uint16(nil), path...), 0)
}
