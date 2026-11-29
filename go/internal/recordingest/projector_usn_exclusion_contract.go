// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package recordingest

import(
    "errors"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

// All native and unfiltered FI source evidence belongs to FI's first v1
// release. A separately signed USNCustodyExclusion receipt carries omission
// authority; no imaginary v2 transport contract is permitted.
const USNVolumeWithExclusionsVersion=usnOriginalVolumeVersion

// validateUSNVolumeExclusionBinding is the mandatory first-release v1 source/header
// pairing check. It does not grant authority to trust a raw-v1/unfiltered
// header with excluded records, nor does a hash of discarded records prove
// NTFS ancestry. The signed Windows native witness is source attestation.
func validateUSNVolumeExclusionBinding(
    h usnVolumeHeaderPayload,
    receipt records.USNCustodyExclusionReceipt,
)error{
    if err:=records.ValidateUSNCustodyExclusionReceipt(receipt);err!=nil{return err}
    if h.Version!=USNVolumeWithExclusionsVersion ||
        h.CaptureScopeID!=receipt.CaptureScopeID ||
        h.JournalID!=receipt.JournalID ||
        h.StartUSN!=receipt.StartUSN ||
        h.NextUSN!=receipt.NextUSN ||
        h.VolumeIdentity!=receipt.VolumeIdentity ||
        h.SourceRecordCount!=receipt.RetainedRecordCount ||
        h.SourceBatchSHA256!=receipt.RetainedBatchSHA256{
        return errors.New("FI first-release v1 header does not bind exact signed exclusion receipt")
    }
    return nil
}
