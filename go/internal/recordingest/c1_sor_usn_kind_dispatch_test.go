//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import "testing"

// The Windows volume-source sender records must traverse BOTH the header-first
// P5 dispatcher and the governed P6 USN dependency writer on FreeBSD.
func TestC1VolumeSourceUSNKindP5P6Parity(t *testing.T) {
    for _, kind := range []string{"USNScopedCapture", "USNSelectiveObservation"} {
        t.Run(kind, func(t *testing.T) {
            parsed, family, err := classifyCanonicalSpoolRecord(canonicalDispatchFixture(kind, "{}"))
            if err != nil || parsed != kind || family != spoolDispatchUSN {
                t.Fatalf("P5 dispatch kind=%q family=%d err=%v", parsed, family, err)
            }
            p6, err := privateP6KindFamily(kind)
            if err != nil || p6 != privateP6USN {
                t.Fatalf("P6 dispatch family=%d err=%v, expected USN", p6, err)
            }
            continuous, err := privateFamilyForRecordKind(kind)
            if err != nil || continuous != privateFamilyUSN {
                t.Fatalf("continuous dispatch family=%d err=%v, expected USN", continuous, err)
            }
        })
    }
}
