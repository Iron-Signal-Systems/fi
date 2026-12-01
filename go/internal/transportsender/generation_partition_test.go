// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportsender

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/Iron-Signal-Systems/fi/go/internal/spool"
	"github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

const fixturePartitionLimit=8192

func partitionFixture(t *testing.T)(string,string,RawGeneration){
	t.Helper()
	parent:=t.TempDir()
	spoolDir:=filepath.Join(parent,"spool")
	stage:=filepath.Join(parent,"stage")
	for _,dir:=range []string{spoolDir,stage}{if err:=os.Mkdir(dir,0700);err!=nil{t.Fatal(err)}}
	for i:=0;i<3;i++{
		payload:=append(bytes.Repeat([]byte{'x'},4096),byte('\n'))
		writeGenerationTestBatch(t,spoolDir,fmt.Sprintf("20261201T190000.000000000Z-%016x",i+1),payload)
	}
	raw,found,err:=RolloverPublishedSpool(spoolDir)
	if err!=nil||!found{t.Fatalf("freeze fixture: found=%v err=%v",found,err)}
	return spoolDir,stage,raw
}

func assertPartitionedPairs(t *testing.T,root,id string){
	t.Helper()
	entries,err:=os.ReadDir(root)
	if err!=nil{t.Fatal(err)}
	if len(entries)!=3{t.Fatalf("expected 3 child generations, got %v",entries)}
	seen:=map[string]bool{}
	for i,entry:=range entries{
		if entry.Name()!=partitionChildName(id,i){t.Fatalf("unexpected partition child: %q",entry.Name())}
		child:=filepath.Join(root,entry.Name())
		count,err:=spool.ValidatePublishedSpoolStructureLocked(child)
		if err!=nil||count!=1{t.Fatalf("partition pair count=%d err=%v",count,err)}
		files,err:=os.ReadDir(child)
		if err!=nil{t.Fatal(err)}
		for _,file:=range files{
			if seen[file.Name()]{t.Fatalf("duplicate source artifact %q",file.Name())}
			seen[file.Name()]=true
			if filepath.Ext(file.Name())==".json"{
				v,err:=spool.VerifyManifest(filepath.Join(child,file.Name()))
				if err!=nil||!v.Verified{t.Fatalf("partition evidence failed verification: %v",err)}
			}
		}
		groups,err:=planRawPartitions(child,fixturePartitionLimit)
		if err!=nil||len(groups)!=1{t.Fatalf("partition did not fit configured budget: %v",err)}
	}
	if len(seen)!=6{t.Fatalf("original source artifacts lost: %v",seen)}
}

func TestPartitionRawGenerationPreservesCompleteBatchPairs(t *testing.T){
	spoolDir,stage,raw:=partitionFixture(t)
	root:=filepath.Dir(raw.GenerationDir)
	changed,err:=PartitionRawGenerationForLimit(root,raw,fixturePartitionLimit)
	if err!=nil||!changed{t.Fatalf("partition failed: changed=%v err=%v",changed,err)}
	assertPartitionedPairs(t,root,raw.GenerationID)
	if err:=RecoverRawGenerationPartitions(root);err!=nil{t.Fatal(err)}
	key,cert:=generationTestSigningCertificate(t,"iss-fs-01.iss.local")
	for i:=0;i<3;i++{
		next,found,err:=NextRawGeneration(root)
		if err!=nil||!found{t.Fatalf("partition queue: found=%v err=%v",found,err)}
		sealed,err:=BuildRawTransportGeneration(context.Background(),GenerationSealConfig{
			BatchSigner:key,BatchSigningCertificate:cert,SourceID:"iss-fs-01.iss.local",
			SpoolDir:spoolDir,StageRoot:stage,MaxCanonicalBytes:fixturePartitionLimit,
			MaxEncodedBytes:fixturePartitionLimit,
		},next)
		if err!=nil{t.Fatal(err)}
		d:=sealed.Published.Signed.Descriptor
		if d.CanonicalBytes>fixturePartitionLimit||d.EncodedDataBytes>fixturePartitionLimit||d.ArtifactCount!=2{
			t.Fatalf("invalid partition generation envelope: %+v",d)
		}
	}
	if _,found,err:=NextRawGeneration(root);err!=nil||found{t.Fatalf("raw custody not reconciled: found=%v err=%v",found,err)}
}

func TestPartitionRecoveryFinishesInterruptedChildPromotion(t *testing.T){
	_,_,raw:=partitionFixture(t)
	root:=filepath.Dir(raw.GenerationDir)
	id:=raw.GenerationID
	ready:=filepath.Join(root,partitionReadyPrefix+id)
	if err:=os.Mkdir(ready,0700);err!=nil{t.Fatal(err)}
	groups,err:=planRawPartitions(raw.GenerationDir,fixturePartitionLimit)
	if err!=nil||len(groups)!=3{t.Fatalf("fixture plan: %v",err)}
	for i,group:=range groups{
		child:=filepath.Join(ready,partitionChildName(id,i))
		if err:=os.Mkdir(child,0700);err!=nil{t.Fatal(err)}
		for _,pair:=range group{for _,name:=range pair.names{
			if err:=os.Link(filepath.Join(raw.GenerationDir,name),filepath.Join(child,name));err!=nil{t.Fatal(err)}
		}}
	}
	// Crash after original was retired from selection and one child moved.
	if err:=publishGenerationDirectory(raw.GenerationDir,filepath.Join(root,partitionSourcePrefix+id));err!=nil{t.Fatal(err)}
	first:=partitionChildName(id,0)
	if err:=publishGenerationDirectory(filepath.Join(ready,first),filepath.Join(root,first));err!=nil{t.Fatal(err)}
	if err:=RecoverRawGenerationPartitions(root);err!=nil{t.Fatal(err)}
	assertPartitionedPairs(t,root,id)
	if err:=RecoverRawGenerationPartitions(root);err!=nil{t.Fatal(err)}
	assertPartitionedPairs(t,root,id)
}

func TestPartitionRecoveryNeverDeletesOriginalAfterIncompleteOpen(t *testing.T){
	_,_,raw:=partitionFixture(t)
	root:=filepath.Dir(raw.GenerationDir)
	if err:=os.Mkdir(filepath.Join(root,partitionOpenPrefix+raw.GenerationID),0700);err!=nil{t.Fatal(err)}
	if err:=RecoverRawGenerationPartitions(root);err!=nil{t.Fatal(err)}
	n,err:=spool.ValidatePublishedSpoolStructureLocked(raw.GenerationDir)
	if err!=nil||n!=3{t.Fatalf("original custody lost after staging crash: n=%d err=%v",n,err)}
	if changed,err:=PartitionRawGenerationForLimit(root,raw,1024);err==nil||changed{
		t.Fatal("indivisible oversized batch was accepted")
	}
	n,err=spool.ValidatePublishedSpoolStructureLocked(raw.GenerationDir)
	if err!=nil||n!=3{t.Fatalf("original custody lost after rejected split: n=%d err=%v",n,err)}
}

func TestGenerationCanonicalCeilingRejectsBeforeRawRetirement(t *testing.T){
	spoolDir,stage,raw:=partitionFixture(t)
	key,cert:=generationTestSigningCertificate(t,"iss-fs-01.iss.local")
	_,err:=BuildRawTransportGeneration(context.Background(),GenerationSealConfig{
		BatchSigner:key,BatchSigningCertificate:cert,SourceID:"iss-fs-01.iss.local",
		SpoolDir:spoolDir,StageRoot:stage,MaxCanonicalBytes:fixturePartitionLimit,
		MaxEncodedBytes:fixturePartitionLimit,
	},raw)
	if !errors.Is(err,transportgeneration.ErrCanonicalLimitExceeded){t.Fatalf("oversized canonical generation accepted: %v",err)}
	if n,err:=spool.ValidatePublishedSpoolStructureLocked(raw.GenerationDir);err!=nil||n!=3{
		t.Fatalf("source retired on canonical-limit rejection: n=%d err=%v",n,err)
	}
	if _,found,err:=NextTransportGeneration(stage,"iss-fs-01.iss.local");err!=nil||found{
		t.Fatalf("oversized generation exposed to transport: found=%v err=%v",found,err)
	}
}
