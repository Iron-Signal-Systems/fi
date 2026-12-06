// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ntfs

import (
    "time"
    "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

// ValidateObservation checks the shared record representation immediately
// before a successful NTFS observation leaves this package.
//
// Windows API/path safety is checked while collecting. This function checks the
// record boundary: required identities, canonical values, parent binding,
// observation time, security state, reparse state/payload, stream ordering,
// optional integrated content hashes/prefix, collection entry/method/status,
// warning ordering, and whole-observation state consistency.
func ValidateObservation(observation Observation) error {
    return validateObservation(observation,nil)
}

// ValidatedDescriptors carries the original binary security evidence from
// the complete observation validation, not a second descriptor decode.
type ValidatedDescriptors struct {
    DACL []byte
    SACL []byte
    // ContentPrefix is nil for non-present/absent observations; a present
    // zero-length sample is a non-nil empty slice.
    ContentPrefix []byte
    ContentPrefixValidated bool
    RootPaths,FilePaths records.ValidatedPathBytes
    StreamNames []records.ValidatedStreamNames
    PathsAndStreamsValidated bool
    Metadata records.ValidatedMetadataValues
    ObservedAt time.Time
    MetadataValidated bool
    HashBytes uint64
    HashCountValidated bool
}

func ValidateObservationWithDescriptors(observation Observation)(ValidatedDescriptors,error){
    var raw ValidatedDescriptors
    if err:=validateObservation(observation,&raw);err!=nil{return ValidatedDescriptors{},err}
    return raw,nil
}

func validateObservation(observation Observation, descriptors *ValidatedDescriptors) error {
    rootPaths,err:=records.ValidateGovernedRootIdentityRaw(observation.GovernedRoot)
    if err!=nil{return err}
	if err := records.ValidatePathContainment(observation.Containment); err != nil {
		return err
	}
	if err := records.ValidateVolumeIdentity(observation.VolumeIdentity); err != nil {
		return err
	}
	if err := records.ValidateNTFSObjectIdentity(observation.ObjectIdentity); err != nil {
		return err
	}
	if err := records.ValidateParentObjectBinding(observation.ParentBinding); err != nil {
		return err
	}
	if err := records.ValidateSubjectKind(observation.SubjectKind); err != nil {
		return err
	}
    filePaths,err:=records.ValidatePathBindingRaw(observation.PathBinding)
    if err!=nil{return err}
    observedAt,err:=records.ValidateObservedAtValue(observation.ObservedAt)
    if err!=nil{return err}
    metadata,err:=records.ValidateMetadataObservationValues(observation.Metadata)
    if err!=nil{return err}
    if descriptors!=nil{
        descriptors.Metadata=metadata
        descriptors.ObservedAt=observedAt
        descriptors.MetadataValidated=true
    }
	dacl,err:=records.ValidateSecurityObservationRaw(observation.Security)
	if err!=nil{return err}
	sacl,err:=records.ValidateSACLObservationRaw(observation.SACL)
	if err!=nil{return err}
	if descriptors!=nil{
	    descriptors.DACL=dacl
	    descriptors.SACL=sacl
	}
	if err := records.ValidateReparseObservation(observation.Reparse); err != nil {
		return err
	}
    if descriptors!=nil{
        streams,err:=records.ValidateStreamInventoryRaw(observation.StreamInventory)
        if err!=nil{return err}
        descriptors.RootPaths=rootPaths
        descriptors.FilePaths=filePaths
        descriptors.StreamNames=streams
        descriptors.PathsAndStreamsValidated=true
    }else if err:=records.ValidateStreamInventory(observation.StreamInventory);err!=nil{return err}
	if (observation.ContentHashes == nil) != (observation.ContentPrefix == nil) {
		return &records.ValidationError{Code: "Conflict", Field: "content_observation"}
	}
    if observation.ContentHashes!=nil{
        count,err:=records.ValidateContentHashObservationValues(*observation.ContentHashes)
        if err!=nil{return err}
        if descriptors!=nil{
            descriptors.HashBytes=count
            descriptors.HashCountValidated=true
        }
    }
	if observation.ContentPrefix != nil {
        raw,err:=records.ValidateContentPrefixObservationRaw(*observation.ContentPrefix)
        if err!=nil{return err}
        if descriptors!=nil{
            descriptors.ContentPrefix=raw
            descriptors.ContentPrefixValidated=true
        }
	}
	switch observation.CollectionEntryMethod {
	case CollectionEntryPath, CollectionEntryNTFSFileID:
	default:
		return &records.ValidationError{Code: "UnsupportedValue", Field: "collection_entry_method"}
	}
	switch observation.CollectionMethod {
	case records.CollectionBackupAuthorityWindowsNTFS,
		records.CollectionDirectWindowsNTFS:
	default:
		return &records.ValidationError{Code: "UnsupportedValue", Field: "collection_method"}
	}
	if err := records.ValidateObservationStatus(observation.ObservationStatus); err != nil {
		return err
	}
	if err := records.ValidateObservationWarnings(observation.Warnings); err != nil {
		return err
	}
	return validateObservationConsistency(observation)
}
