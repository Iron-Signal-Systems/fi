//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
 "context"
 "errors"
 "github.com/jackc/pgx/v5"
)

// Never select a new physical layout from an environment switch or a
// partially applied migration. The fixed relation names/types distinguish
// the old layout from the fully converted layout.
func c1NormalizedUSNLayout(ctx context.Context,tx pgx.Tx)(bool,error){
 var raw,scoped string
 var normalized,rollback,staged int
 err:=tx.QueryRow(ctx,`
SELECT coalesce(max(c.relkind::text) FILTER(WHERE c.relname='usn_volume_change'),''),
 coalesce(max(c.relkind::text) FILTER(WHERE c.relname='usn_scoped_change'),''),
 count(*) FILTER(WHERE c.relkind='r' AND c.relname IN
 ('usn_normalized_interval','usn_normalized_event','usn_normalized_raw_origin','usn_normalized_scoped_origin')),
 count(*) FILTER(WHERE c.relkind='r' AND c.relname IN ('usn_volume_change_rollback','usn_scoped_change_rollback')),
 count(*) FILTER(WHERE c.relname IN ('usn_normalized_raw_readback','usn_normalized_scoped_readback'))
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='fi'
`).Scan(&raw,&scoped,&normalized,&rollback,&staged)
 if err!=nil{return false,err}
 if raw=="r"&&scoped=="r"&&normalized==0&&rollback==0&&staged==0{return false,nil}
 if raw=="v"&&scoped=="v"&&normalized==4&&rollback==2&&staged==0{return true,nil}
 return false,errors.New("FI C1: incomplete normalized USN storage cutover")
}
func c1CanonicalPhysicalTables(normalized bool)map[string]bool{
 out:=make(map[string]bool,len(bootstrapSoRTables)+4)
 for _,name:=range bootstrapSoRTables{out[name]=true}
 if normalized{
  delete(out,"usn_volume_change");delete(out,"usn_scoped_change")
  for _,name:=range []string{"usn_volume_change_rollback","usn_scoped_change_rollback","usn_normalized_interval","usn_normalized_event","usn_normalized_raw_origin","usn_normalized_scoped_origin"}{out[name]=true}
 }
 return out
}
func c1NormalizedUSNWorkerPermissions(ctx context.Context,tx pgx.Tx)error{
 var allowed bool
 err:=tx.QueryRow(ctx,`
SELECT has_database_privilege(current_user,current_database(),'TEMPORARY')
 AND has_table_privilege(current_user,'fi.usn_volume_change','SELECT')
 AND has_table_privilege(current_user,'fi.usn_scoped_change','SELECT')
 AND NOT has_table_privilege(current_user,'fi.usn_volume_change_rollback','INSERT')
 AND NOT has_table_privilege(current_user,'fi.usn_scoped_change_rollback','INSERT')
 AND NOT has_table_privilege(current_user,'fi.usn_volume_change_rollback','UPDATE')
 AND NOT has_table_privilege(current_user,'fi.usn_scoped_change_rollback','UPDATE')
 AND NOT has_table_privilege(current_user,'fi.usn_volume_change_rollback','DELETE')
 AND NOT has_table_privilege(current_user,'fi.usn_scoped_change_rollback','DELETE')
 AND NOT has_table_privilege(current_user,'fi.usn_volume_change_rollback','TRUNCATE')
 AND NOT has_table_privilege(current_user,'fi.usn_scoped_change_rollback','TRUNCATE')
`).Scan(&allowed)
 if err!=nil{return err}
 if !allowed{return errors.New("FI C1: normalized worker TEMP/readback/rollback permissions unsafe or missing")}
 return nil
}
