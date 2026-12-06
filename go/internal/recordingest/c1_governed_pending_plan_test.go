//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
	"strings"
    "regexp"
    "sort"
	"testing"
)

func c1PendingExecutableSQL(sql string) string {
	var out strings.Builder
	for _, line := range strings.Split(sql, "\n") {
		if i := strings.Index(line, "--"); i >= 0 {
			line = line[:i]
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	return out.String()
}

// The generated plan must never touch populated authoritative FI tables.
// Real execution is reserved for a disposable PostgreSQL 18 acceptance test.
func TestC1GovernedPendingPlanContainsOnlyAdditiveIsolatedDDL(t *testing.T) {
	plan, err := C1GovernedPendingPlan()
	if err != nil {
		t.Fatal(err)
	}
	if len(plan) != 18 {
        t.Fatalf("expected seventeen checksum-pinned migrations and lifecycle DDL, got %d", len(plan))
	}
	if plan[0].Name != "0001_relational.sql" ||
		plan[4].Name != "0005_usn_capture_binding.sql" ||
		plan[5].Name != "0006_usn_scoped_capture.sql" ||
		plan[6].Name != "0007_usn_selective_observation.sql" ||
        plan[7].Name != "0008_serverwide_ntfs_evidence.sql" ||
        plan[8].Name != "0009_server_baseline_receipts.sql" ||
        plan[9].Name != "0010_usn_custody_exclusion.sql" ||
        plan[10].Name != "0011_usn_source_attestation_v1.sql" ||
        plan[11].Name != "0012_server_baseline_delegated_coverage.sql" ||
        plan[12].Name != "0013_usn_multi_root_exclusion.sql" ||
        plan[13].Name != "0014_usn_expanded_exclusion_policy.sql" ||
        plan[14].Name != "0015_usn_selective_volume_binding.sql" ||
        plan[15].Name != "0016_redundant_ingest_indexes.sql" ||
        plan[16].Name != "0017_usn_scoped_history_index.sql" ||
        plan[17].Name != "c1_governed_pending_control" {
		t.Fatal("C1 pending: unapproved source migration order")
	}
	for _, step := range plan {
		executable := c1PendingExecutableSQL(step.SQL)
		for _, forbidden := range []string{
			"fi_recovery_projection", "fi_recovery.", "CREATE TABLE fi.",
			"ALTER TABLE fi.", "INSERT INTO fi.", "DELETE FROM fi.",
			"DROP TABLE", "DROP SCHEMA", "DROP INDEX CONCURRENTLY",
			"\nBEGIN;\n", "\nCOMMIT;\n",
		} {
			if strings.Contains(executable, forbidden) {
				t.Fatalf("unsafe C1 pending SQL in %s: %q", step.Name, forbidden)
			}
		}
	}
	first := c1PendingExecutableSQL(plan[0].SQL)
	if !strings.Contains(first, "CREATE SCHEMA fi_c1_pending AUTHORIZATION fi_owner") ||
		!strings.Contains(first, "CREATE TABLE fi_c1_pending.recorded_generation") ||
		!strings.Contains(first, "CREATE TABLE fi_c1_pending.source_record") {
		t.Fatal("C1 pending: missing complete FK substrate")
	}
	if !strings.Contains(plan[4].SQL, "fi_c1_pending.usn_read_boundary") ||
        !strings.Contains(plan[5].SQL, "fi_c1_pending.usn_scoped_capture") ||
        !strings.Contains(plan[6].SQL, "fi_c1_pending.usn_selective_observation") ||
        !strings.Contains(plan[7].SQL, "fi_c1_pending.usn_volume_header") ||
        !strings.Contains(plan[8].SQL, "fi_c1_pending.server_baseline_receipt") ||
        !strings.Contains(plan[9].SQL, "fi_c1_pending.usn_custody_exclusion") ||
        !strings.Contains(plan[10].SQL, "fi_c1_pending.usn_volume_source_coverage") ||
		!strings.Contains(plan[3].SQL,
			"DROP INDEX fi_c1_pending.windows_security_event_field_name_idx;") {
		t.Fatal("C1 pending: USN/Security DDL drift")
	}
}

func TestC1GovernedPendingControlCannotClaimAcceptance(t *testing.T) {
	control := c1PendingExecutableSQL(c1PendingControlDDL)
	expected := []string{
		"c1_pending_exact_signed_identity_uq",
		"FOREIGN KEY (source_id, generation_id, receipt_sha256, transfer_sha256,",
		"CHECK (octet_length(receipt_sha256) = 32)",
		"CHECK (octet_length(transfer_sha256) = 32)",
		"CREATE UNIQUE INDEX fi_c1_pending_one_unretired_generation",
		"WHERE state <> 'Retired'",
		"verifier_b_receipt_sha256 = receipt_sha256",
		"REVOKE ALL ON fi_c1_pending.ingest_journal FROM fi_ingest",
        "GRANT SELECT ON fi_c1_pending.ingest_journal TO fi_ingest",
		"REVOKE ALL ON fi_c1_pending.generation_control FROM fi_ingest",
		"GRANT SELECT ON fi_c1_pending.generation_control TO fi_ingest",
		"GRANT INSERT (source_id, generation_id, receipt_sha256, transfer_sha256,",
	}
	for _, fragment := range expected {
		if !strings.Contains(control, fragment) {
			t.Fatalf("C1 pending missing safety constraint %q", fragment)
		}
	}
	for _, forbidden := range []string{
		"'Accepted'", "INSERT INTO fi.ingest_journal",
		"GRANT UPDATE ON fi_c1_pending.generation_control",
		"GRANT INSERT ON fi_c1_pending.generation_control",
	} {
		if strings.Contains(control, forbidden) {
			t.Fatalf("C1 pending control can claim authority prematurely: %q", forbidden)
		}
	}
}


// The C220 DEV-only RESET_DB must validate the actual 0012 pending view
// contract, not a stale 0009 view count. Both namespaces have exactly five
// named views; migrations 0011 and 0012 replace earlier view definitions.
func TestC1GovernedPending0012ExactViewContractForDevReset(t *testing.T) {
    plan,err:=C1GovernedPendingPlan()
    if err!=nil{t.Fatal(err)}
    viewDDL:=regexp.MustCompile("(?im)^\\s*CREATE (?:OR REPLACE )?VIEW fi_c1_pending\\.([a-z0-9_]+)\\s+AS")
    count:=make(map[string]int)
    for _,step:=range plan {
        for _,match:=range viewDDL.FindAllStringSubmatch(c1PendingExecutableSQL(step.SQL),-1){
            count[match[1]]++
        }
    }
    want:=map[string]int{
        "usn_volume_interval_coverage":1,
        "usn_volume_unmatched_changes":1,
        "server_baseline_receipt_evidence_counts":2, // 0009 definition replaced by 0012
        "usn_volume_v2_attested_coverage":2, // 0010 definition replaced by 0011
        "usn_volume_source_coverage":1,
    }
    if len(count)!=len(want){t.Fatalf("Pending 0012 expected five views, got %+v",count)}
    names:=make([]string,0,len(count))
    for name,n:=range count {
        if want[name]!=n{t.Errorf("Pending view %s DDL occurrences=%d wanted %d",name,n,want[name])}
        names=append(names,name)
    }
    sort.Strings(names)
    const pinned="server_baseline_receipt_evidence_counts,usn_volume_interval_coverage,usn_volume_source_coverage,usn_volume_unmatched_changes,usn_volume_v2_attested_coverage"
    if strings.Join(names,",")!=pinned{t.Fatalf("RESET_DB expected view inventory differs: %q",strings.Join(names,","))}
}

func TestC1GovernedPendingExpandedPolicyIsolation(t *testing.T){
 plan,err:=C1GovernedPendingPlan()
 if err!=nil{t.Fatal(err)}
 sql:=c1PendingExecutableSQL(plan[13].SQL)
 if !strings.Contains(sql,"ALTER TABLE fi_c1_pending.usn_custody_exclusion")||
  !strings.Contains(sql,"VerifiedNTFSCustodyAncestryV3")||
  strings.Count(sql,"DROP CONSTRAINT")!=2||strings.Count(sql,"ADD CONSTRAINT")!=2||
  strings.Contains(sql,"ADD COLUMN")||strings.Contains(sql,"CREATE TABLE")||strings.Contains(sql,"CREATE VIEW"){
  t.Fatal("C1 pending expanded policy changed more than the existing constraints")
 }
}

func TestC1GovernedPendingRedundantIndexMigrationIsolation(t *testing.T){
    plan,err:=C1GovernedPendingPlan()
    if err!=nil{t.Fatal(err)}
    sql:=c1PendingExecutableSQL(plan[15].SQL)
    if strings.Count(sql,"DROP INDEX ")!=2||
        !strings.Contains(sql,"DROP INDEX fi_c1_pending.ingest_journal_attempt_idx;")||
        !strings.Contains(sql,"DROP INDEX fi_c1_pending.usn_volume_change_interval_idx;")||
        strings.Contains(sql,"DROP CONSTRAINT")||strings.Contains(sql,"CASCADE"){
        t.Fatal("Pending 0016 index-only migration drift")
    }
}
