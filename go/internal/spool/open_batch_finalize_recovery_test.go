// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package spool

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCommittedPrefixRecoversInterruptedDataRename(t *testing.T){
	var charges uint64
	deny:=false
	denial:=errors.New("capacity denied")
	l:=explicitLaneFixture(t,BatchCapacityAuthority{
		Reserve:func(n uint64)(func(uint64)error,error){
			if deny{return nil,denial}
			return func(growth uint64)error{if growth>n{t.Fatal("growth exceeded reservation")};charges+=growth;return nil},nil
		},
		Poison:func()error{t.Fatal("unexpected poison");return nil},
	})
	id:=CollectorIdentity{ExecutablePath:"fixture",ExecutableSHA256:strings.Repeat("a",64)}
	w,err:=l.NewWriter(id);if err!=nil{t.Fatal(err)}
	if err:=w.Append("Fixture","scope",1);err!=nil{t.Fatal(err)}
	p,ok,err:=w.SyncOpenPrefix();if err!=nil||!ok{t.Fatal(err)}
	openPath,work:=w.openPath,w.workDir
	if err:=w.Abandon();err!=nil{t.Fatal(err)}
	name:="batch-"+p.BatchID
	if err:=durableRename(openPath,filepath.Join(work,name+".jsonl"));err!=nil{t.Fatal(err)}
	temp:=filepath.Join(work,name+".manifest.json.open")
	partial:=[]byte("{")
	if err:=os.WriteFile(temp,partial,0600);err!=nil{t.Fatal(err)}
	charges+=uint64(len(partial)) // measured existing footprint
	deny=true
	if _,_,err:=l.RecoverCommittedPrefix(p,id);!errors.Is(err,denial){t.Fatalf("denied: %v",err)}
	if b,err:=os.ReadFile(temp);err!=nil||string(b)!=string(partial){t.Fatal("denied recovery mutated metadata")}
	deny=false
	resumed,b,err:=l.RecoverCommittedPrefix(p,id)
	if err!=nil||resumed!=nil||b.Manifest.BatchID!=p.BatchID{t.Fatalf("final recovery: %+v %v",b,err)}
	if b.Manifest.DataSHA256!=p.SHA256||b.Manifest.RecordCount!=p.Records{t.Fatal("prefix lost")}
	var actual uint64
	for _,path:=range []string{b.DataPath,b.ManifestPath}{i,err:=os.Stat(path);if err!=nil{t.Fatal(err)};actual+=uint64(i.Size())}
	if charges!=actual{t.Fatalf("charged %d actual %d",charges,actual)}
	prior:=charges
	_,again,err:=l.RecoverCommittedPrefix(p,id)
	if err!=nil||again.ManifestSHA256!=b.ManifestSHA256||charges!=prior{t.Fatal("repeat recovery changed final membership",err)}
	r,err:=ReadCheckpointReleases(l.policy.ReleaseDirectory)
	if err!=nil||len(r)!=0{t.Fatal("recovery granted sender release",err)}
}
