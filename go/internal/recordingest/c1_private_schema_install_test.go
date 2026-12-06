//go:build fi_c1_sor_dev

package recordingest

import (
    "strings"
    "testing"
)

func TestC1PrivateSchemaPlanOnlyExactPrivateMigrations(t *testing.T){
    plan,err:=C1PrivateSchemaPlan()
    if err!=nil{t.Fatal(err)}
    if len(plan)!=18{t.Fatalf("expected seventeen canonical migrations and recovery ledger, got %d",len(plan))}
    if plan[0].Name!="0001_relational.sql"||
        plan[4].Name!="0005_usn_capture_binding.sql"||
        plan[5].Name!="0006_usn_scoped_capture.sql"||
        plan[6].Name!="0007_usn_selective_observation.sql"||
        plan[7].Name!="0008_serverwide_ntfs_evidence.sql"||
        plan[8].Name!="0009_server_baseline_receipts.sql"||
        plan[9].Name!="0010_usn_custody_exclusion.sql"||
        plan[10].Name!="0011_usn_source_attestation_v1.sql"||
        plan[11].Name!="0012_server_baseline_delegated_coverage.sql"||
        plan[12].Name!="0013_usn_multi_root_exclusion.sql"||
        plan[13].Name!="0014_usn_expanded_exclusion_policy.sql"||
        plan[14].Name!="0015_usn_selective_volume_binding.sql"||
        plan[15].Name!="0016_redundant_ingest_indexes.sql"||
        plan[16].Name!="0017_usn_scoped_history_index.sql"||
        plan[17].Name!="fi_recovery_private_ledger"{
        t.Fatal("native private schemas lost exact seventeen FI DDL source order")
    }
    for _,item:=range plan{
        // Audit executable SQL, not explanatory "--" migration comments.
        // The frozen, SHA-pinned source files must retain their comments;
        // removing a comment must not alter the installer SQL itself.
        var executable strings.Builder
        for _,line:=range strings.Split(item.SQL,"\n"){
            if i:=strings.Index(line,"--");i>=0{
                line=line[:i]
            }
            executable.WriteString(line)
            executable.WriteByte('\n')
        }
        sql:=executable.String()
        if item.SQL==""||
            strings.Contains(sql,"fi.source_record")||
            strings.Contains(sql,"CREATE TABLE fi.")||
            strings.Contains(sql,"DROP INDEX CONCURRENTLY")||
            strings.Contains(sql,"\nBEGIN;\n")||
            strings.Contains(sql,"\nCOMMIT;\n"){
            t.Fatalf("unsafe or non-atomic executable private SQL migration: %s",item.Name)
        }
    }
    if !strings.Contains(plan[0].SQL,
        "CREATE SCHEMA fi_recovery_projection AUTHORIZATION fi_owner")||
        !strings.Contains(plan[17].SQL,"CREATE TABLE fi_recovery.typed_window")||
        !strings.Contains(plan[8].SQL,"fi_recovery_projection.server_baseline_receipt")||
        !strings.Contains(plan[9].SQL,"fi_recovery_projection.usn_custody_exclusion")||
        !strings.Contains(plan[10].SQL,"fi_recovery_projection.usn_volume_source_coverage")||
        !strings.Contains(plan[7].SQL,"fi_recovery_projection.usn_volume_header")||
        !strings.Contains(plan[6].SQL,"fi_recovery_projection.usn_selective_observation")||
        !strings.Contains(plan[5].SQL,"fi_recovery_projection.usn_scoped_capture")||
        !strings.Contains(plan[4].SQL,"fi_recovery_projection.usn_read_boundary"){
        t.Fatal("C1 private schema lacks original FI relational, USN or recovery tables")
    }
}
func TestC1PrivateSchemaRejectsUnsafeTransactionEnvelope(t *testing.T){
    for _,sql:=range []string{
        "BEGIN;","\nBEGIN;\nSELECT 1;\n",
        "\nCOMMIT;\n","\nBEGIN;\nBEGIN;\nCOMMIT;\n",
        "\nBEGIN;\nCOMMIT;\nCOMMIT;\n",
    }{
        if _,err:=c1MigrationWithoutTransactionEnvelope(sql);err==nil{
            t.Fatalf("unbalanced or repeated transaction wrapper accepted: %q",sql)
        }
    }
}

func TestC1ExpandedExclusionPolicyOnlyMigration(t *testing.T){
 plan,err:=C1PrivateSchemaPlan()
 if err!=nil{t.Fatal(err)}
 sql:=plan[13].SQL
 if !strings.Contains(sql,"ALTER TABLE fi_recovery_projection.usn_custody_exclusion")||
  !strings.Contains(sql,"VerifiedNTFSCustodyAncestryV3")||
  strings.Count(sql,"DROP CONSTRAINT")!=2||strings.Count(sql,"ADD CONSTRAINT")!=2||
  strings.Contains(sql,"ADD COLUMN")||strings.Contains(sql,"CREATE TABLE")||strings.Contains(sql,"CREATE VIEW"){
  t.Fatal("expanded exclusion must change only the two existing policy constraints")
 }
}

func TestC1V1SelectiveVolumeBindingMigrationIsolation(t *testing.T){
    plan,err:=C1PrivateSchemaPlan()
    if err!=nil{t.Fatal(err)}
    sql:=plan[14].SQL
    if !strings.Contains(sql,"ALTER TABLE fi_recovery_projection.usn_selective_observation")||
        !strings.Contains(sql,"REFERENCES fi_recovery_projection.usn_volume_header(source_record_id)")||
        strings.Contains(sql,"REFERENCES fi_recovery_projection.usn_scoped_capture")||
        strings.Contains(sql,"UPDATE ")||strings.Contains(sql,"DELETE ")||strings.Contains(sql,"TRUNCATE "){
        t.Fatal("v1 selective binding must be FK-only and retain immutable source evidence")
    }
}

func TestC1RedundantIndexesMigrationIsolation(t *testing.T){
    plan,err:=C1PrivateSchemaPlan()
    if err!=nil{t.Fatal(err)}
    sql:=plan[15].SQL
    if strings.Count(sql,"DROP INDEX ")!=2||
        !strings.Contains(sql,"DROP INDEX fi_recovery_projection.ingest_journal_attempt_idx;")||
        !strings.Contains(sql,"DROP INDEX fi_recovery_projection.usn_volume_change_interval_idx;")||
        strings.Contains(sql,"DROP CONSTRAINT")||strings.Contains(sql,"DROP TABLE")||strings.Contains(sql,"CASCADE"){
        t.Fatal("index-only migration changed evidence or constraint contract")
    }
}
