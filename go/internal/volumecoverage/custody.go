// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package volumecoverage

import (
	"errors"
	"fmt"
	"strings"
)

// ExcludeDedicatedCustodyVolume reconciles all-volume NTFS discovery with FI's
// immutable raw-USN custody boundary. Every discovered NTFS source is captured
// EXCEPT the one dedicated FI durable-writer volume. The exception is always
// emitted as a visible coverage gap; it is never called a complete host scan.
//
// The caller must independently prove that ALL FI durable writers resolve to
// this SAME GUID and that no governed root lives there. This function is pure:
// it does not query or mutate NTFS, USN, state, or the source cursor.
func ExcludeDedicatedCustodyVolume(plan Plan, custodyGUID string) (Plan, error) {
	guid := strings.ToLower(strings.TrimSpace(custodyGUID))
	if !strings.HasPrefix(guid, `\\?\volume{`) || !strings.HasSuffix(guid, `}\`) {
		return Plan{}, errors.New("FI custody exclusion needs an independently proven NTFS volume GUID")
	}
	out := Plan{
		Sources: make([]Source, 0, len(plan.Sources)),
		Gaps:    append([]Gap(nil), plan.Gaps...),
	}
	matches := 0
	for _, source := range plan.Sources {
		if !strings.EqualFold(source.VolumeIdentity.VolumeGUID, guid) {
			out.Sources = append(out.Sources, source)
			continue
		}
		matches++
		out.Gaps = append(out.Gaps, Gap{
			NativeVolumeName: source.VolumeIdentity.VolumeGUID,
			MountPaths:       append([]string(nil), source.MountPaths...),
			Code:             "FIInternalCustodyVolumeExcluded",
			Detail:           "dedicated FI durable capture/spool/stage/state writer volume; original USN capture and server baseline are deliberately not claimed for this volume",
		})
	}
	if matches != 1 {
		return Plan{}, fmt.Errorf("FI custody volume GUID must match exactly one discovered local NTFS source (matched %d); no source plan authorized", matches)
	}
	if len(out.Sources) == 0 {
		return Plan{}, errors.New("FI custody isolation leaves no independent NTFS source to capture")
	}
	return out, nil
}
