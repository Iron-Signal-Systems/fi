// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package rooteval

import (
	"errors"

	"github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

// CommitOpenBatch binds source progress and an already synced evidence
// prefix in the SAME atomic checkpoint replacement. This experimental
// transaction is not yet called by live baseline services. The exclusive
// producer must supply the witness from its own SyncOpenPrefix operation,
// after all tasks represented by counts have been marked complete.
func (j *Journal) CommitOpenBatch(counts Counters,prefix spool.OpenBatchPrefix)error{
	if j==nil||counts.Entries<=0||counts.Entries!=j.pendingCompletions{
		return errors.New("baseline open prefix task count differs")
	}
	if err:=prefix.Validate();err!=nil{return err}
	prior:=j.progress.OpenBatch
	if prior!=(spool.OpenBatchPrefix{}){
		if prefix.BatchID!=prior.BatchID||prefix.CreatedAt!=prior.CreatedAt||prefix.Collector!=prior.Collector||
			prefix.Bytes<=prior.Bytes||prefix.Records<=prior.Records{
			return errors.New("baseline open prefix identity or progress regressed")
		}
	}
	if int64(prefix.Records-prior.Records)<counts.Entries{
		return errors.New("baseline open prefix lacks evidence for completed tasks")
	}
	if err:=j.commitThroughRangesWithPrefix(j.completionHead,j.pendingTail,counts,nil,encodeCompletionRanges(j.completed),prefix);err!=nil{return err}
	j.pendingCompletions=0
	return nil
}

// CatalogFinalizedOpenBatch replaces the committed prefix with the exact
// finalized manifest catalog member. No new task progress may be hidden
// in this closure. The caller owns sender release AFTER this succeeds.
// The supplied finalized member must be a trusted writer result or the
// output of VerifyFinalizedPrefix under exclusive recovery ownership.
func (j *Journal) CatalogFinalizedOpenBatch(final spool.FinalizedBatch)error{
	if j==nil||j.pendingCompletions!=0||j.pendingTail!=j.progress.Tail||
		j.completionHead!=j.progress.Head{
		return errors.New("baseline prefix closure has uncommitted tasks")
	}
	p:=j.progress.OpenBatch
	if err:=p.Validate();err!=nil{return err}
	m:=final.Manifest
	if m.BatchID!=p.BatchID||m.Collector!=p.Collector||m.CreatedAt!=p.CreatedAt||
		m.RecordCount!=p.Records||m.DataBytes!=p.Bytes||m.DataSHA256!=p.SHA256{
		return errors.New("baseline finalized batch differs from committed prefix")
	}
	b:=Batch{ManifestPath:final.ManifestPath,ManifestSHA256:final.ManifestSHA256,DataSHA256:m.DataSHA256,RecordCount:m.RecordCount}
	return j.commitThroughRangesWithPrefix(j.completionHead,j.pendingTail,Counters{},[]Batch{b},encodeCompletionRanges(j.completed),spool.OpenBatchPrefix{})
}
