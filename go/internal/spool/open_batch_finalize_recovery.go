// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package spool

import (
	"errors"
	"os"
	"path/filepath"
)

// RecoverCommittedPrefix handles the exact batch named by the source
// journal under exclusive producer ownership. Existing bytes must already
// be charged by the authority. A nonnil writer means collection can
// resume; a finalized member means catalog closure is still required.
// Neither result grants a sender release.
func (l *AccountedLane) RecoverCommittedPrefix(p OpenBatchPrefix,identity CollectorIdentity)(*Writer,FinalizedBatch,error){
	var zero FinalizedBatch
	if l==nil||!laneAdmitted(l){return nil,zero,ErrBatchCapacityAuthority}
	if err:=p.Validate();err!=nil{return nil,zero,err}
	dir,err:=PhysicalSpoolDir(l.policy.Directory)
	if err!=nil{return nil,zero,err}
	work,err:=CollectorWorkDir(l.policy.Directory)
	if err!=nil{return nil,zero,err}
	name:="batch-"+p.BatchID
	openPath:=filepath.Join(work,name+".open")
	dataPath:=filepath.Join(work,name+".jsonl")
	manifestPath:=filepath.Join(work,name+".manifest.json")
	tempPath:=manifestPath+".open"
	finalPath:=filepath.Join(dir,name+".manifest.json")
	openExists,err:=recoveryRegularFileExists(openPath)
	if err!=nil{return nil,zero,err}
	preparedExists,err:=recoveryRegularFileExists(dataPath)
	if err!=nil{return nil,zero,err}
	manifestExists,err:=recoveryRegularFileExists(manifestPath)
	if err!=nil{return nil,zero,err}
	tempExists,err:=recoveryRegularFileExists(tempPath)
	if err!=nil{return nil,zero,err}
	finalExists,err:=recoveryRegularFileExists(finalPath)
	if err!=nil{return nil,zero,err}
	if openExists{
		w,err:=l.ResumeMeasuredOpenPrefix(p,identity)
		return w,zero,err
	}
	if finalExists{
		final,err:=VerifyFinalizedPrefix(dir,p)
		if err!=nil{return nil,zero,err}
		// Prepared pairs surviving cleanup are reconciled by the normal
		// measured startup recovery before catalog advancement.
		if manifestExists{
			m,err:=readPreparedPublicationManifest(manifestPath)
			if err!=nil{return nil,zero,err}
			if m!=final.Manifest{return nil,zero,errors.New("FI conflicting private finalized manifest")}
			if err:=recoverIndependentPreparedPair(dir,work,manifestPath,m,&l.capacity);err!=nil{return nil,zero,err}
		}else if preparedExists||tempExists{
			return nil,zero,errors.New("FI ambiguous residual private publication")
		}
		return nil,final,nil
	}
	if !preparedExists{return nil,zero,errors.New("FI committed evidence prefix missing")}
	suffix,err:=VerifyPreparedPrefix(work,p)
	if err!=nil{return nil,zero,err}
	if suffix!=0{return nil,zero,errors.New("FI prepared batch contains uncommitted evidence")}
	m:=Manifest{
		Version:ManifestVersion,BatchID:p.BatchID,TargetBatchSize:l.policy.MaxBatchRecords,
		RecordCount:p.Records,DataBytes:p.Bytes,DataSHA256:p.SHA256,
		DataFile:name+".jsonl",Collector:p.Collector,CreatedAt:p.CreatedAt,CompletedAt:canonicalNow(),
	}
	if err:=validateManifest(m);err!=nil{return nil,zero,err}
	if manifestExists{
		private,err:=VerifyFinalizedPrefix(work,p)
		if err!=nil{return nil,zero,err}
		if tempExists{return nil,zero,errors.New("FI conflicting prepared manifest temporary")}
		if err:=recoverIndependentPreparedPair(dir,work,manifestPath,private.Manifest,&l.capacity);err!=nil{return nil,zero,err}
		final,err:=VerifyFinalizedPrefix(dir,p)
		return nil,final,err
	}
	// The data rename was durable but the manifest was not. No published
	// copies can exist before the private manifest is complete.
	for _,path:=range []string{
		filepath.Join(dir,name+".jsonl"),
		filepath.Join(dir,name+".jsonl.fi-publish-open"),
		filepath.Join(dir,name+".manifest.json.fi-publish-open"),
	}{
		exists,err:=recoveryRegularFileExists(path)
		if err!=nil{return nil,zero,err}
		if exists{return nil,zero,errors.New("FI publication without private manifest")}
	}
	// The incomplete manifest is derived metadata, not source evidence.
	// Rebuild it only after proving the exact data and reserving new growth.
	before:=uint64(p.Bytes)
	if tempExists{
		info,err:=os.Lstat(tempPath)
		if err!=nil{return nil,zero,err}
		if info.Size()<0||info.Size()>maxAccountedManifestBytes{return nil,zero,ErrBatchCapacityAuthority}
		before+=uint64(info.Size())
	}
	peak,err:=batchPeakBytes(uint64(p.Bytes))
	if err!=nil{return nil,zero,err}
	reserve:=peak-uint64(p.Bytes)
	finish,err:=l.capacity.Reserve(reserve)
	if err!=nil{return nil,zero,err}
	fail:=func(err error)(*Writer,FinalizedBatch,error){return nil,zero,errors.Join(ErrBatchCapacityAuthority,err,l.capacity.Poison())}
	if finish==nil{return fail(errors.New("FI recovered finalization missing settlement"))}
	if tempExists{
		if err:=os.Remove(tempPath);err!=nil{return fail(err)}
	}
	if err:=writeManifest(manifestPath,m);err!=nil{return fail(err)}
	if _,_,_,err:=publishIndependentPreparedPair(dir,dataPath,manifestPath,m);err!=nil{return fail(err)}
	after,err:=replayBatchFootprint(dir,work,m)
	if err!=nil{return fail(err)}
	var growth uint64
	if after>before{growth=after-before}
	if growth>reserve{return fail(ErrBatchCapacityAuthority)}
	if err:=finish(growth);err!=nil{return fail(err)}
	final,err:=VerifyFinalizedPrefix(dir,p)
	return nil,final,err
}
