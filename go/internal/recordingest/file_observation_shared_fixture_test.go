// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
    "crypto/md5"
    "crypto/sha1"
    "crypto/sha256"
    "encoding/base64"
    "encoding/binary"
    "encoding/hex"
    "fmt"
    "strconv"
    "unicode/utf16"
    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
)

const backlogFileScope = "fi-backlog-file-scope"

func backlogFileUTF16Path(path string) string {
	u := utf16.Encode([]rune(path))
	data := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(data[i*2:], v)
	}
	return base64.RawURLEncoding.EncodeToString(data)
}

// A production-shaped observation, with repeatable volume/root/object keys,
// independent file metadata and the normal content hash and child families.
func backlogFileObservation(index int, observed string) (fileObservationPayload, error) {
	const rootPath = `C:\FI-Backlog-File`
	const volumeGUID = `\\?\Volume{12345678-1234-1234-1234-123456789abc}\`
	volume := records.VolumeIdentity{
		MethodVersion: ntfs.IdentityMethodVersion, VolumeGUID: volumeGUID, VolumeSerial: "123456789",
	}
	rootObj := records.NTFSObjectIdentity{
		MethodVersion: ntfs.IdentityMethodVersion, FileReferenceNumber: "5", SequenceNumber: "1",
	}
	obj := records.NTFSObjectIdentity{
		MethodVersion:       ntfs.IdentityMethodVersion,
		FileReferenceNumber: strconv.Itoa(1000 + index), SequenceNumber: "1",
	}
	path := fmt.Sprintf(`%s\file-%06d.bin`, rootPath, index)
	content := []byte(fmt.Sprintf("%016d", index))
	md5sum := md5.Sum(content)
	sha1sum := sha1.Sum(content)
	sha256sum := sha256.Sum256(content)
	hashes := records.ContentHashObservation{
		State: records.ContentHashPresent, BytesHashed: "16",
		MD5: hex.EncodeToString(md5sum[:]), SHA1: hex.EncodeToString(sha1sum[:]),
		SHA256: hex.EncodeToString(sha256sum[:]),
	}
	prefix := records.ContentPrefixObservation{
		State: records.ContentPrefixPresent, BytesObserved: "16",
		PrefixBase64URL: base64.RawURLEncoding.EncodeToString(content),
	}
	sd := make([]byte, 20)
	sd[0] = 1
	sd[3] = 0x80
	security, err := records.ParseSecurityDescriptor(sd)
	if err != nil {
		return fileObservationPayload{}, err
	}
	sacl, err := records.ParseSACLDescriptor(sd)
	if err != nil {
		return fileObservationPayload{}, err
	}
	stream := records.StreamIdentityFromRawUTF16(utf16.Encode([]rune(`::$DATA`)))
	obs := ntfs.Observation{
		GovernedRoot: records.GovernedRootIdentity{
			ScopeID:                       backlogFileScope,
			RequestedPathUTF16LEBase64URL: backlogFileUTF16Path(rootPath),
			ResolvedPathUTF16LEBase64URL:  backlogFileUTF16Path(rootPath),
			MethodVersion:                 ntfs.ContainmentMethodVersion, VolumeIdentity: volume, ObjectIdentity: rootObj,
		},
		Containment:    records.PathContainment{MethodVersion: ntfs.ContainmentMethodVersion},
		VolumeIdentity: volume, ObjectIdentity: obj,
		ParentBinding: records.ParentObjectBindingFor(rootObj),
		SubjectKind:   records.SubjectFile,
		PathBinding: records.PathBinding{
			RequestedPathUTF16LEBase64URL: backlogFileUTF16Path(path),
			ResolvedPathUTF16LEBase64URL:  backlogFileUTF16Path(path),
		},
		ObservedAt: observed,
		Metadata: records.MetadataObservation{
			LogicalSize: "16", AllocatedSize: "4096", CreationTime: observed,
			LastWriteTime: observed, ChangeTime: observed, LastAccessTime: observed,
			RawAttributes: "32", LinkCount: "1",
		},
		Security: security, SACL: sacl,
		Reparse: records.ReparseObservation{
			State:      records.ReparseStateNotPresent,
			DataState:  records.ReparseDataStateNotApplicable,
			DataFormat: records.ReparseDataFormatNotApplicable,
		},
		StreamInventory: records.StreamInventory{
			State: records.ObservationStatePresent,
			Streams: []records.StreamObservation{{
				Identity: stream, LogicalSize: "16", AllocatedSize: "4096",
			}},
		},
		ContentHashes: &hashes, ContentPrefix: &prefix,
		CollectionEntryMethod: ntfs.CollectionEntryPath,
		CollectionMethod:      records.CollectionDirectWindowsNTFS,
		ObservationStatus:     records.ObservationComplete,
	}
	return fileObservationPayload{NTFS: obs, ContentHashes: hashes}, nil
}

