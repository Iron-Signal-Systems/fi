package recordingest

import (
 "os"
 "path/filepath"
 "regexp"
 "strings"
 "testing"
)

func TestBootstrapSoRPlanCoversExactly59MigrationTables(t *testing.T) {
 ddl:=strings.Builder{}
 for _,file:=range []string{"0001_relational.sql","0002_source_families.sql","0006_usn_scoped_capture.sql","0007_usn_selective_observation.sql","0008_serverwide_ntfs_evidence.sql","0009_server_baseline_receipts.sql","0010_usn_custody_exclusion.sql"}{
  b,err:=os.ReadFile(filepath.Join("..","..","..","database","schema",file))
  if err!=nil{t.Fatal(err)}
  ddl.Write(b)
 }
 re:=regexp.MustCompile(`(?m)^CREATE TABLE fi\.([a-z0-9_]+) \(`)
 matches:=re.FindAllStringSubmatch(ddl.String(),-1)
 var tables []string
 for _,match:=range matches {tables=append(tables,match[1])}
 if len(tables)!=59 {t.Fatalf("relational DDL changed: found %d table names",len(tables))}
 order,err:=bootstrapSoRPromotionOrder(tables,nil)
 if err!=nil {t.Fatal(err)}
 if len(order)!=58 {t.Fatal("promotion lost or duplicated one table")}
 if _,ok:=bootstrapIdentityColumns["source_record"];!ok {t.Fatal("source record identity omitted")}
}

func TestBootstrapSoRPlanPreservesFKOrderAndFailsClosed(t *testing.T) {
 tables:=append([]string(nil),bootstrapSoRTables...)
 edges:=[][2]string{
  {"source_batch","recorded_generation"},
  {"source_record","source_batch"},
  {"windows_security_event","source_record"},
  {"windows_security_event_field","windows_security_event"},
  {"usn_object_change_reason","usn_object_change"},
  {"usn_object_change","usn_object_observation"},
  {"usn_scoped_change","usn_scoped_capture"},
  {"usn_scoped_capture","source_record"},
  {"usn_scoped_change","ntfs_object"},
  {"usn_selective_observation","usn_scoped_capture"},
  {"usn_selective_observation","source_record"},
  {"usn_selective_observation_trigger","usn_selective_observation"},
  {"usn_selective_observation_trigger","source_record"},
  {"usn_volume_header","source_record"},
  {"usn_volume_header","ntfs_volume"},
  {"usn_volume_change","source_record"},
  {"usn_custody_exclusion","source_record"},
  {"usn_custody_exclusion","ntfs_volume"},
  {"server_baseline_observation","source_record"},
  {"server_baseline_observation","ntfs_volume"},
  {"server_baseline_observation","ntfs_object"},
  {"server_baseline_collection_error","source_record"},
  {"server_baseline_receipt","source_record"},
 }
 order,err:=bootstrapSoRPromotionOrder(tables,edges)
 if err!=nil {t.Fatal(err)}
 pos:=make(map[string]int)
 for i,n:=range order{pos[n]=i}
 for _,pair:=range edges {
  if pos[pair[1]]>=pos[pair[0]]{t.Fatalf("child %s preceded parent %s",pair[0],pair[1])}
 }
 if _,err:=bootstrapSoRPromotionOrder(tables,append(edges,[2]string{"source_batch","source_record"}));err==nil{
  t.Fatal("cyclic FK plan accepted")
 }
 if _,err:=bootstrapSoRPromotionOrder(append(tables,"unapproved_table"),nil);err==nil{
  t.Fatal("new table silently excluded from publication")
 }
 if _,err:=bootstrapSoRPromotionOrder(tables[:48],nil);err==nil{
  t.Fatal("missing table silently accepted")
 }
}
