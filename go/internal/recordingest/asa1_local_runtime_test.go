//go:build fi_c1_sor_dev && !windows

package recordingest

import (
    "testing"
    "time"
)

func TestASA1LocalRuntimeRejectsUnsafeBoundsAndRoles(t *testing.T){
    c:=ASA1LocalRuntimeConfig{MaxSQLWorkers:32,ActiveLimit:4,ParkLimit:8,BMinWorkers:1,BMaxWorkers:4,BQueueDepth:8,BCPUTarget:85,
        Poll:time.Second,MaxCanonicalBytes:1<<30,MaxEncodedBytes:1<<30,MaxDataBytes:512<<20,MaxManifestBytes:1<<20,
        WorkerDSN:"host=/tmp dbname=fi user=fi_c1_writer port=5432",PublisherDSN:"host=/other dbname=fi user=fi_c1_publisher port=5432"}
    if _,err:=c.validate();err==nil{t.Fatal("different local socket identities admitted")}
    c.BMinWorkers=5
    if _,err:=c.validate();err==nil{t.Fatal("invalid B limits admitted")}
}
