//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package recordingest

import(
 "strings"
 "testing"
)

// Migration 0010 is already deployed in the FI v1 development SoR.
// The view correction must be append-only, preserving its source history.
func TestUSNAttestationMigration0011PreservesOriginalV1Evidence(t *testing.T){
 scripts,err:=c1CanonicalSchemaMigrations()
 if err!=nil{t.Fatal(err)}
 if len(scripts)!=13||scripts[9].Name!="0010_usn_custody_exclusion.sql"||
  scripts[10].Name!="0011_usn_source_attestation_v1.sql"{
  t.Fatal("FI USN source attestation migration order or pinned history changed")
 }
 s:=scripts[10].SQL
 for _,required:=range []string{
  "CREATE OR REPLACE VIEW fi.usn_volume_v2_attested_coverage",
  "CREATE VIEW fi.usn_volume_source_coverage",
  "h.source_contract_version IN ('fi-usn-volume-source/1','fi-usn-volume-source/2')",
  "x.source_record_id IS NOT NULL AND cov.all_source_ordinals_present",
  "h.source_record_count=x.retained_record_count",
  "h.source_batch_sha256=x.retained_batch_sha256",
  "h.ntfs_volume_id=x.ntfs_volume_id",
  "x.original_record_count=x.retained_record_count+x.excluded_record_count",
  "WHEN a.claimed_original_records IS NULL THEN 'RetainedCompleteNoExclusionReceipt'",
  "WHEN a.retained_and_exclusion_attested THEN 'RetainedCompleteReceiptAttested'",
  "ELSE 'ReceiptMismatch'",
 }{
  if !strings.Contains(s,required){t.Fatalf("USN attestation rule missing: %q",required)}
 }
 for _,forbidden:=range []string{
  "WHERE h.source_contract_version='fi-usn-volume-source/2'",
  "UPDATE fi.usn_volume_header",
  "UPDATE fi.usn_custody_exclusion",
  "DELETE FROM fi.",
  "DROP TABLE",
  "TRUNCATE",
 }{
  if strings.Contains(s,forbidden){t.Fatalf("USN attestation migration contains unapproved clause: %q",forbidden)}
 }
}
