//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
    "bytes"
    "context"
    "encoding/json"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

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


 // TestC1RealUSNCanonicalRecordPrepare models the two source-bound captures
 // and two independently reported outcomes that 22B sent in one signed
 // generation. It feeds actual canonical JSON envelopes (not kind-only
 // placeholders) through the same block dispatch and P5 prepare functions
 // used on C220, and asserts their P6 ordering family. Relational SQL and
 // independent B are separately tested on disposable PostgreSQL 18.
 func TestC1RealUSNCanonicalRecordPrepare(t *testing.T) {
     makePair := func(status, reason string) []spool.Record {
         capture := testUSNScopedCapturePayload()
         outcome := usnSelectiveObservationPayload{
             Version: usnSelectiveObservationVersion,
             CaptureScopeID: capture.CaptureScopeID,
             GovernedScopeID: capture.GovernedScopeID,
             VolumeIdentity: capture.VolumeIdentity,
             RootIdentity: capture.RootIdentity,
             FileIdentity: capture.Included[0].Source.FileIdentity,
             JournalID: capture.JournalID,
             StartUSN: capture.StartUSN,
             NextUSN: capture.NextUSN,
             SourceBatchSHA256: capture.SourceBatchSHA256,
             TriggerUSNs: []string{capture.Included[0].Source.USN},
             ObservedAt: capture.CapturedAt,
             Status: status,
             ReasonCode: reason,
         }
         if err := validateUSNScopedCapture(capture.GovernedScopeID, capture); err != nil {
             t.Fatalf("source-bound NTFS capture fixture invalid: %v", err)
         }
         if err := validateUSNSelectiveObservation(outcome.GovernedScopeID, outcome); err != nil {
             t.Fatalf("independent NTFS outcome fixture invalid: %v", err)
         }
         mk := func(kind string, payload any) spool.Record {
             bytes, err := json.Marshal(payload)
             if err != nil { t.Fatal(err) }
             return spool.Record{
                 Version: spool.RecordVersion, RecordKind: kind,
                 ScopeID: capture.GovernedScopeID,
                 WrittenAt: capture.CapturedAt,
                 Payload: bytes,
             }
         }
         return []spool.Record{
             mk("USNScopedCapture", capture),
             mk("USNSelectiveObservation", outcome),
         }
     }

     first := makePair("Unavailable", "OriginalFileIDNoLongerExists")
     second := makePair("OutsideGovernedRoot", "CurrentHandleOutsideRoot")
     // Match the observed 22B counts: two captures and two selective outcomes.
     original := []spool.Record{first[0], second[0], first[1], second[1]}
     var wire bytes.Buffer
     for _, rec := range original {
         encoded, err := json.Marshal(rec)
         if err != nil { t.Fatal(err) }
         wire.Write(encoded)
         wire.WriteByte('\n')
     }
     kinds := []string{"USNScopedCapture", "USNScopedCapture",
         "USNSelectiveObservation", "USNSelectiveObservation"}
     seen := 0
     metrics, err := streamCanonicalSpoolBlocks(
         context.Background(), &wire, 113, 1<<20,
         func(raw []byte, kind string, family spoolDispatchFamily) error {
             if seen >= len(kinds) || kind != kinds[seen] || family != spoolDispatchUSN {
                 t.Fatalf("ordinal %d unexpected dispatch kind=%q family=%d",seen+1,kind,family)
             }
             prepared, _, selected, prepErr := privateFamilyP3Prepare(raw, kind, family)
             if prepErr != nil { t.Fatalf("ordinal %d original P5 preparation: %v", seen+1, prepErr) }
             if selected || prepared.Record.RecordKind != kind ||
                 !bytes.Equal(prepared.RawRecordBytes, raw) {
                 t.Fatalf("ordinal %d P5 changed signed source or selected unrelated Security path",seen+1)
             }
             p6, p6Err := privateP6KindFamily(kind)
             if p6Err != nil || p6 != privateP6USN {
                 t.Fatalf("ordinal %d P6 wrong family=%d err=%v",seen+1,p6,p6Err)
             }
             switch kind {
             case "USNScopedCapture":
                 var payload usnScopedCapturePayload
                 if e := decodeStrictPayload(prepared.Record.Payload, &payload); e != nil {
                     t.Fatal(e)
                 }
                 if e := validateUSNScopedCapture(prepared.Record.ScopeID, payload); e != nil {
                     t.Fatalf("original USN source facts altered: %v",e)
                 }
             case "USNSelectiveObservation":
                 var payload usnSelectiveObservationPayload
                 if e := decodeStrictPayload(prepared.Record.Payload, &payload); e != nil {
                     t.Fatal(e)
                 }
                 if e := validateUSNSelectiveObservation(prepared.Record.ScopeID, payload); e != nil {
                     t.Fatalf("independent NTFS outcome altered: %v",e)
                 }
             }
             seen++
             return nil
         },
     )
     if err != nil || seen != 4 || metrics.Records != 4 ||
         metrics.ByFamily[spoolDispatchUSN] != 4 {
         t.Fatalf("real canonical USN P5/P6 path incomplete seen=%d metrics=%+v err=%v",seen,metrics,err)
     }
 }
