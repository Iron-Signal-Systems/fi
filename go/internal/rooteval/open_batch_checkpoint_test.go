// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package rooteval

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func TestOpenBatchCheckpointAndExactCatalogTransition(t *testing.T){
	root:=t.TempDir()
	run:=filepath.Join(root,"run")
	j,err:=Open(run,"root","run","start");if err!=nil{t.Fatal(err)}
	dir:=filepath.Join(root,"spool")
	w,err:=spool.NewWriter(dir,250000,spool.CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)})
	if err!=nil{t.Fatal(err)}
	if err:=w.Append("Fixture","scope",map[string]int{"i":1});err!=nil{t.Fatal(err)}
	p,ok,err:=w.SyncOpenPrefix();if err!=nil||!ok{t.Fatal(err)}
	initial:=j.Status()
	if err:=j.MarkCompleted(initial.Head,initial.Tail);err!=nil{t.Fatal(err)}
	if err:=j.CommitOpenBatch(Counters{Entries:1,FileObservations:1},p);err!=nil{t.Fatal(err)}
	if j.Status().OpenBatch!=p||j.Status().BatchCount!=0{t.Fatal("prefix not committed independently")}
	if err:=j.CommitCompleted(Counters{},nil);err==nil{t.Fatal("legacy commit erased open prefix")}
	if _,ok,err:=NextTaskRetirement(j.Status(),0);err!=nil||ok{t.Fatalf("premature retirement: %v %v",ok,err)}
	if err:=j.Close();err!=nil{t.Fatal(err)}
	j,err=Open(run,"root","run","start");if err!=nil{t.Fatal(err)}
	defer j.Close()
	if j.Status().OpenBatch!=p||j.Status().Entries!=1{t.Fatal("restart lost prefix")}
	if err:=w.Close();err!=nil{t.Fatal(err)}
	final,err:=spool.VerifyFinalizedPrefix(dir,p);if err!=nil{t.Fatal(err)}
	bad:=final;bad.Manifest.RecordCount++
	if err:=j.CatalogFinalizedOpenBatch(bad);err==nil{t.Fatal("wrong closure accepted")}
	if err:=j.CatalogFinalizedOpenBatch(final);err!=nil{t.Fatal(err)}
	if j.Status().OpenBatch!=(spool.OpenBatchPrefix{})||j.Status().BatchCount!=1||j.Status().Entries!=1{t.Fatal("catalog closure changed task count or retained prefix")}
	if err:=j.CatalogFinalizedOpenBatch(final);err==nil{t.Fatal("duplicate catalog closure accepted")}
}
