// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package transportsender

import (
 "github.com/Iron-Signal-Systems/fi/go/internal/filewitness"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

const (
	partitionOpenPrefix = ".fi-partition-open-"
	partitionReadyPrefix = ".fi-partition-ready-"
	partitionSourcePrefix = ".fi-partition-source-"
	partitionDonePrefix = ".fi-partition-done-"
)

// The canonical envelope is bounded independently from compression. Reserve
// conservative space for framing and zstd expansion; the sealer separately
// enforces the exact signed canonical and encoded byte ceilings. An individual
// published batch pair is indivisible and never re-encoded or rewritten here.
func generationPartitionBudget(limit uint64) (uint64,error) {
	if limit <= 128 { return 0,errors.New("FI generation partition ceiling too small") }
	return limit-limit/64-64,nil
}

type partitionPair struct {
	names [2]string
	bytes uint64
}

func partitionArtifactBound(name string, size uint64)(uint64,error){
	// Canonical format: name length + name, 4 bytes per <=1 MiB chunk,
	// terminating zero chunk and 8-byte file length. Round upward and
	// include extra per-artifact headroom; never underestimate framing.
	chunks:=size/(1<<20)+1
	overhead:=uint64(len(name))+32+4*chunks
	if size>^uint64(0)-overhead{return 0,errors.New("FI generation artifact size overflow")}
	return size+overhead,nil
}

func planRawPartitions(dir string,limit uint64)([][]partitionPair,error){
	budget,err:=generationPartitionBudget(limit)
	if err!=nil{return nil,err}
	pairs,err:=spool.ValidatePublishedSpoolStructureLocked(dir)
	if err!=nil{return nil,err}
	if pairs==0{return nil,errors.New("empty FI frozen generation")}
	entries,err:=os.ReadDir(dir)
	if err!=nil{return nil,err}
	var groups [][]partitionPair
	var group []partitionPair
	var used uint64
	for _,entry:=range entries{
		name:=entry.Name()
		if !strings.HasSuffix(name,".jsonl"){continue}
		manifest:=strings.TrimSuffix(name,".jsonl")+".manifest.json"
		pair:=partitionPair{names:[2]string{name,manifest}}
		for _,n:=range pair.names{
			info,err:=os.Lstat(filepath.Join(dir,n))
			if err!=nil{return nil,err}
			if !info.Mode().IsRegular()||info.Size()<=0{return nil,fmt.Errorf("invalid FI raw artifact %q",n)}
			bound,err:=partitionArtifactBound(n,uint64(info.Size()))
			if err!=nil{return nil,err}
			if pair.bytes>^uint64(0)-bound{return nil,errors.New("FI raw pair size overflow")}
			pair.bytes+=bound
		}
		if pair.bytes>budget{return nil,fmt.Errorf("FI indivisible batch %q exceeds generation partition budget",name)}
		if len(group)>0&&pair.bytes>budget-used{
			groups=append(groups,group)
			group=nil
			used=0
		}
		group=append(group,pair)
		used+=pair.bytes
	}
	if len(group)>0{groups=append(groups,group)}
	return groups,nil
}

func partitionChildPrefix(id string)string{return generationDirectoryPrefix+id+"-part-"}
func partitionChildName(id string,index int)string{return fmt.Sprintf("%s%08d",partitionChildPrefix(id),index+1)}
func partitionChildOf(name,id string)bool{
	prefix:=partitionChildPrefix(id)
	if !strings.HasPrefix(name,prefix){return false}
	suffix:=strings.TrimPrefix(name,prefix)
	if len(suffix)!=8{return false}
	for _,c:=range suffix{if c<'0'||c>'9'{return false}}
	return suffix!="00000000"
}

func partitionDirectoryExists(path string)(bool,error){
	info,err:=os.Lstat(path)
	if errors.Is(err,os.ErrNotExist){return false,nil}
	if err!=nil{return false,err}
	if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return false,fmt.Errorf("FI partition path is not a real directory: %q",path)}
	return true,nil
}

// PartitionRawGenerationForLimit runs in the single local builder, never in
// the active-spool publication guard or network sender. It stages same-volume
// hard links to unchanged manifest/data pairs, then commits the partition
// namespace. No raw artifact is retired before every pair is represented in
// a complete child. Recovery completes all promotions before any child can be
// selected for sealing. A failed link or unprovable inventory fails closed.
func PartitionRawGenerationForLimit(rawRoot string,raw RawGeneration,limit uint64)(bool,error){
	if err:=validateRawGeneration(raw,rawRoot);err!=nil{return false,err}
	groups,err:=planRawPartitions(raw.GenerationDir,limit)
	if err!=nil{return false,err}
	if len(groups)<=1{return false,nil}
	if len(groups)>99999999{return false,errors.New("FI generation partition count exceeds identity bound")}
	id:=raw.GenerationID
	open:=filepath.Join(rawRoot,partitionOpenPrefix+id)
	ready:=filepath.Join(rawRoot,partitionReadyPrefix+id)
	if err:=os.Mkdir(open,0700);err!=nil{return false,err}
	// Incomplete open staging is recovered only while the original is intact.
	for i,group:=range groups{
		child:=filepath.Join(open,partitionChildName(id,i))
		if err:=os.Mkdir(child,0700);err!=nil{return false,err}
		for _,pair:=range group{
			for _,name:=range pair.names{
				if err:=os.Link(filepath.Join(raw.GenerationDir,name),filepath.Join(child,name));err!=nil{
					return false,fmt.Errorf("stage unchanged FI partition artifact %q: %w",name,err)
				}
			}
		}
	}
	if err:=verifyPartitionInventory(rawRoot,open,raw.GenerationDir,id,false);err!=nil{return false,err}
	if err:=publishGenerationDirectory(open,ready);err!=nil{return false,err}
	if err:=finishReadyPartition(rawRoot,id);err!=nil{return false,err}
	return true,nil
}

// verifyPartitionInventory checks the union of staged and already-promoted
// children against the intact original by file identity, not merely names or
// counts. It rejects duplicates, missing files, foreign artifacts and split
// manifest/data pairs. The original is still authoritative during this check.
func verifyPartitionInventory(root,staging,source,id string,allowPromoted bool)error{
	entries,err:=os.ReadDir(source)
	if err!=nil{return err}
	original:=make(map[string]os.FileInfo,len(entries))
	for _,entry:=range entries{
		info,err:=filewitness.Lstat(filepath.Join(source,entry.Name()))
		if err!=nil{return err}
		if !info.Mode().IsRegular(){return errors.New("FI partition source contains nonregular artifact")}
		original[entry.Name()]=info
	}
	if len(original)==0{return errors.New("FI partition source is empty")}
	seen:=make(map[string]bool,len(original))
	childNames:=make(map[string]bool)
	check:=func(parent string,entry os.DirEntry)error{
		name:=entry.Name()
		if !partitionChildOf(name,id)||childNames[name]||!entry.IsDir()||entry.Type()&os.ModeSymlink!=0{
			return fmt.Errorf("invalid or duplicate FI partition child %q",name)
		}
		childNames[name]=true
		dir:=filepath.Join(parent,name)
		count,err:=spool.ValidatePublishedSpoolStructureLocked(dir)
		if err!=nil{return err}
		if count==0{return errors.New("FI partition child has no complete pairs")}
		files,err:=os.ReadDir(dir)
		if err!=nil{return err}
		for _,file:=range files{
			base:=file.Name()
			sourceInfo,ok:=original[base]
			if !ok||seen[base]{return fmt.Errorf("FI partition has missing authority or duplicate artifact %q",base)}
			info,err:=filewitness.Lstat(filepath.Join(dir,base))
			if err!=nil{return err}
			if !info.Mode().IsRegular()||info.Size()!=sourceInfo.Size()||!os.SameFile(info,sourceInfo){
				return fmt.Errorf("FI partition artifact is not the original immutable file: %q",base)
			}
			seen[base]=true
		}
		return nil
	}
	staged,err:=os.ReadDir(staging)
	if err!=nil{return err}
	for _,entry:=range staged{if err:=check(staging,entry);err!=nil{return err}}
	promoted,err:=os.ReadDir(root)
	if err!=nil{return err}
	for _,entry:=range promoted{
		if !partitionChildOf(entry.Name(),id){continue}
		if !allowPromoted{return errors.New("FI partition has unexpected previously promoted child")}
		if err:=check(root,entry);err!=nil{return err}
	}
	if len(childNames)<2||len(seen)!=len(original){return errors.New("FI partition inventory does not reconcile the entire original generation")}
	for i:=0;i<len(childNames);i++{
		if !childNames[partitionChildName(id,i)]{return errors.New("FI partition child sequence has a gap")}
	}
	return nil
}

func finishReadyPartition(root,id string)error{
	raw:=filepath.Join(root,generationDirectoryPrefix+id)
	source:=filepath.Join(root,partitionSourcePrefix+id)
	ready:=filepath.Join(root,partitionReadyPrefix+id)
	done:=filepath.Join(root,partitionDonePrefix+id)
	rawExists,err:=partitionDirectoryExists(raw)
	if err!=nil{return err}
	sourceExists,err:=partitionDirectoryExists(source)
	if err!=nil{return err}
	if rawExists==sourceExists{return errors.New("FI ready partition requires exactly one intact original namespace")}
	if rawExists{
		if err:=verifyPartitionInventory(root,ready,raw,id,false);err!=nil{return err}
		if err:=publishGenerationDirectory(raw,source);err!=nil{return err}
	}
	if err:=verifyPartitionInventory(root,ready,source,id,true);err!=nil{return err}
	entries,err:=os.ReadDir(ready)
	if err!=nil{return err}
	for _,entry:=range entries{
		if !partitionChildOf(entry.Name(),id){return errors.New("unexpected FI ready partition artifact")}
		if err:=publishGenerationDirectory(filepath.Join(ready,entry.Name()),filepath.Join(root,entry.Name()));err!=nil{return err}
	}
	if err:=verifyPartitionInventory(root,ready,source,id,true);err!=nil{return err}
	// All children are now visible and the original has not been removed.
	// The durable done rename is the retirement authorization; recovery must
	// never rebuild consumed children after this point.
	if err:=publishGenerationDirectory(ready,done);err!=nil{return err}
	return cleanupDonePartition(root,id)
}

func cleanupDonePartition(root,id string)error{
	done:=filepath.Join(root,partitionDonePrefix+id)
	source:=filepath.Join(root,partitionSourcePrefix+id)
	empty,err:=directoryHasEntries(done)
	if err!=nil{return err}
	if empty{return errors.New("FI partition completion marker unexpectedly contains entries")}
	if exists,err:=partitionDirectoryExists(source);err!=nil{return err}else if exists{
		if err:=os.RemoveAll(source);err!=nil{return err}
	}
	return os.Remove(done)
}

// RecoverRawGenerationPartitions is called before any network or builder
// activity. Open staging can be abandoned only with its untouched original
// still present. Ready staging is completed, never rebuilt from guesses.
func RecoverRawGenerationPartitions(rawRoot string)error{
	if err:=validateRawGenerationRoot(rawRoot);err!=nil{return err}
	entries,err:=os.ReadDir(rawRoot)
	if err!=nil{return err}
	var ready,done,open []string
	for _,entry:=range entries{
		name:=entry.Name()
		for _,prefix:=range []string{partitionOpenPrefix,partitionReadyPrefix,partitionSourcePrefix,partitionDonePrefix}{
			if !strings.HasPrefix(name,prefix){continue}
			id:=strings.TrimPrefix(name,prefix)
			if id==""||!entry.IsDir()||entry.Type()&os.ModeSymlink!=0{return fmt.Errorf("invalid FI partition recovery entry %q",name)}
			switch prefix{
			case partitionOpenPrefix:open=append(open,id)
			case partitionReadyPrefix:ready=append(ready,id)
			case partitionDonePrefix:done=append(done,id)
			}
		}
	}
	sort.Strings(open);sort.Strings(ready);sort.Strings(done)
	for _,id:=range open{
		exists,err:=partitionDirectoryExists(filepath.Join(rawRoot,generationDirectoryPrefix+id))
		if err!=nil{return err}
		if !exists{return errors.New("FI incomplete partition lacks intact original")}
		for _,prefix:=range []string{partitionReadyPrefix,partitionDonePrefix,partitionSourcePrefix}{
			exists,err:=partitionDirectoryExists(filepath.Join(rawRoot,prefix+id))
			if err!=nil{return err}
			if exists{return errors.New("FI incomplete partition overlaps committed transaction")}
		}
		if err:=os.RemoveAll(filepath.Join(rawRoot,partitionOpenPrefix+id));err!=nil{return err}
	}
	for _,id:=range ready{if err:=finishReadyPartition(rawRoot,id);err!=nil{return err}}
	for _,id:=range done{if err:=cleanupDonePartition(rawRoot,id);err!=nil{return err}}
	entries,err=os.ReadDir(rawRoot)
	if err!=nil{return err}
	for _,entry:=range entries{
		if strings.HasPrefix(entry.Name(),partitionSourcePrefix){return errors.New("FI partition has orphaned retirement source; no data removed")}
	}
	return nil
}
