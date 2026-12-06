// Copyright (c) 2026 John Joseph Wood. All rights reserved.
//go:build fi_c1_sor_dev

package recordingest

import (
    "fmt"
    "strings"
    "testing"
)

// Every P6 kind the source writer commits MUST have exactly one independently
// verified typed child in the same signed group. Unknown kinds fail closed.
func TestC1BWindowTypedRootProofCoversAllP6Kinds(t *testing.T) {
    expected := map[string]string{
		"CollectorIdentity": "collector_identity",
		"DirectoryPrincipalSnapshot": "directory_principal_snapshot",
		"FileObservation": "file_observation",
		"LocalPrincipalSnapshot": "local_principal_snapshot",
		"NTFSCollectionError": "ntfs_collection_error",
		"SMBShareSnapshot": "smb_share_snapshot",
		"SupportingSourceCollectionError": "supporting_source_collection_error",
		"ServerBaselineObservation": "server_baseline_observation",
		"ServerBaselineCollectionError": "server_baseline_collection_error",
		"ServerBaselineReceipt": "server_baseline_receipt",
		"USNContinuityGap": "usn_continuity_gap",
		"USNSelectiveObservation": "usn_selective_observation",
		"USNScopedCapture": "usn_scoped_capture",
		"USNObjectObservation": "usn_object_observation",
		"USNReadBoundary": "usn_read_boundary",
		"USNVolumeHeader": "usn_volume_header",
		"USNVolumeChange": "usn_volume_change",
		"USNCustodyExclusion": "usn_custody_exclusion",
		"WindowsSecurityContinuityGap": "windows_security_continuity_gap",
		"WindowsSecurityCoverage": "windows_security_coverage",
		"WindowsSecurityEvent": "windows_security_event",
    }
    query := backlogWindowTypedRootCoverageSQL
    for kind, table := range expected {
        if _, err := privateP6KindFamily(kind); err != nil {
            t.Fatalf("mapped C1 B kind %q missing from writer: %v", kind, err)
        }
        clause := fmt.Sprintf("WHEN '%s' THEN NOT EXISTS (SELECT 1 FROM fi.%s x WHERE x.source_record_id=sr.source_record_id)", kind, table)
        if n := strings.Count(query, clause); n != 1 {
            t.Errorf("typed root kind=%s table=%s matched clauses=%d, want exactly 1", kind, table, n)
        }
    }
    if n := strings.Count(query, " THEN NOT EXISTS (SELECT 1 FROM fi."); n != len(expected) {
        t.Fatalf("B typed-root map has %d clauses, expected exactly %d: new P6 kinds require explicit child proofs", n, len(expected))
    }
    for _, clause := range []string{
        "ELSE true",
        "sb.recorded_generation_id=$1",
        "sb.batch_id=ANY($2::text[])",
    } {
        if !strings.Contains(query, clause) {
            t.Fatalf("missing required fail-closed or group-scoped C1 B coverage clause %q", clause)
        }
    }
}


// An earlier C220 failure showed B's group proof accepting a selective USN
// child while its separately maintained final-generation CASE rejected it.
// Final and bounded group scans must share one fail-closed kind->table map.
func TestC1BGroupAndFinalProofShareTypedRootMap(t *testing.T) {
    if strings.Count(fiTypedRootMissingPredicateSQL, "WHEN '") != 21 {
        t.Fatal("unexpected number of signed typed-root kinds in shared verifier map")
    }
    if strings.Count(backlogWindowTypedRootCoverageSQL, fiTypedRootMissingPredicateSQL) != 1 {
        t.Fatal("bounded B group verification is not using the shared typed-root map")
    }
    if strings.Count(generationTypedRootCoverageSQL, fiTypedRootMissingPredicateSQL) != 1 {
        t.Fatal("B final generation verification is not using the shared typed-root map")
    }
    required := "WHEN 'USNSelectiveObservation' THEN NOT EXISTS (SELECT 1 FROM fi.usn_selective_observation x WHERE x.source_record_id=sr.source_record_id)"
    if !strings.Contains(generationTypedRootCoverageSQL, required) {
        t.Fatal("B final proof lost projected selective USN source record")
    }
    if !strings.Contains(fiTypedRootMissingPredicateSQL, "ELSE true") {
        t.Fatal("unrecognized signed record kinds must fail closed")
    }
}

func TestC1CombinedSourceAndRootProofUsesExactSharedPredicate(t *testing.T){
 for _,query:=range []string{c1GroupSourceAndRootProofSQL,c1FinalSourceAndRootProofSQL}{
  if strings.Count(query,fiTypedRootMissingPredicateSQL)!=1||
     strings.Count(query,"FROM fi.source_record sr")!=1||
     !strings.Contains(query,"coalesce(sum(sr.record_bytes),0)::bigint")||
     !strings.Contains(query,"sb.recorded_generation_id=$1"){
   t.Fatal("combined proof lost exact source totals, scope or typed-root mapping")
  }
 }
 if !strings.Contains(c1GroupSourceAndRootProofSQL,"sb.batch_id=ANY($2::text[])"){
  t.Fatal("combined group proof is not bounded to original signed batches")
 }
}
