// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package spool

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// ReplayLimits are frozen with the source preparation intent. A changed
// policy must never silently repartition previously published evidence.
type ReplayLimits struct {
	MaxBatchRecords int
	MaxRecordBytes int64
	TargetBatchBytes int64
}

func ConfiguredReplayLimits() (ReplayLimits, error) {
	p, ok := currentPolicy()
	if !ok || p.ReleaseDirectory == "" {
		return ReplayLimits{}, errors.New("replay publication requires an independent producer policy")
	}
	return ReplayLimits{p.MaxBatchRecords,p.MaxRecordBytes,p.TargetBatchBytes},nil
}

type ReplayRecord struct {
	Kind string
	ScopeID string
	Payload json.RawMessage
}

// ReplayGroup is a previously frozen, durable source preparation. Its key
// must identify the immutable source group, not an attempt or wall clock.
// The caller owns bootstrap, intent persistence and the checkpoint/release
// transaction. Publishing this group does NOT release it to the sender.
type ReplayGroup struct {
	Key string
	WrittenAt string
	Collector CollectorIdentity
	Limits ReplayLimits
	Records []ReplayRecord
}

type replayBatch struct {
	manifest Manifest
	data []byte
}

// Security groups are bounded independently of arbitrary spool policy. These
// limits constrain this new API, not the existing baseline or USN writers.
const maxReplayGroupBytes = 128 << 20
// Count and encoded-byte ceilings independently bound an in-memory plan.
const MaxReplayGroupRecords = 250000
var ErrReplayGroupTooLarge=errors.New("FI replay group exceeds record, byte or membership bound")

func planReplayGroup(g ReplayGroup) ([]replayBatch,error) {
	l := g.Limits
	if !validSHA256(g.Key) || g.Collector.ExecutablePath == "" ||
		!validSHA256(g.Collector.ExecutableSHA256) ||
		l.MaxBatchRecords < 1 || l.MaxRecordBytes < 1 || l.TargetBatchBytes < 1 ||
		len(g.Records) < 1 {
		return nil, errors.New("invalid bounded FI replay group")
	}
	if len(g.Records)>MaxReplayGroupRecords{return nil,ErrReplayGroupTooLarge}
	at,err:=time.Parse(time.RFC3339Nano,g.WrittenAt)
	if err!=nil || at.IsZero() || at.UTC().Format("2006-01-02T15:04:05.000000000Z")!=g.WrittenAt {
		return nil,errors.New("invalid canonical FI replay timestamp")
	}
	boundary := BatchBoundary{MaxRecords:l.MaxBatchRecords,TargetBytes:l.TargetBatchBytes}
	var batches []replayBatch
	var data []byte
	count,total:=0,0
	flush:=func(){
		if count==0{return}
		id:=fmt.Sprintf("replay-%s-%06d",g.Key,len(batches)+1)
		sum:=sha256.Sum256(data)
		batches=append(batches,replayBatch{Manifest{
			Version:ManifestVersion,BatchID:id,TargetBatchSize:l.MaxBatchRecords,
			RecordCount:count,DataBytes:int64(len(data)),DataSHA256:hex.EncodeToString(sum[:]),
			DataFile:"batch-"+id+".jsonl",Collector:g.Collector,CreatedAt:g.WrittenAt,CompletedAt:g.WrittenAt,
		},data})
		data=nil
		count=0
	}
	for _,r:=range g.Records{
		if r.Kind==""||r.ScopeID==""||!json.Valid(r.Payload){return nil,errors.New("invalid FI replay record")}
		line,err:=json.Marshal(Record{Version:RecordVersion,RecordKind:r.Kind,ScopeID:r.ScopeID,WrittenAt:g.WrittenAt,Payload:r.Payload})
		if err!=nil{return nil,err}
		line=append(line,'\n')
		n:=int64(len(line))
		if n>l.MaxRecordBytes{return nil,ErrRecordTooLarge}
		if len(line)>maxReplayGroupBytes-total{return nil,ErrReplayGroupTooLarge}
		if boundary.BeforeAppend(count,int64(len(data)),n)!=BatchRemainOpen{flush()}
		if len(batches)>=MaxCheckpointReleaseMembers{return nil,ErrReplayGroupTooLarge}
		data=append(data,line...)
		count++
		total+=len(line)
		if boundary.AfterAppend(count,int64(len(data)),0)!=BatchRemainOpen{flush()}
	}
	flush()
	return batches,nil
}

// Replay knows the serialized manifest and data before writing. Only
// one private and one published copy of this exact pair may coexist.
// Keep the existing extra mismatch-detection byte per data copy.
func replayPairPeak(data,manifest uint64)(peak,retained uint64,err error){
 if data==0||manifest==0||manifest>maxAccountedManifestBytes||data>^uint64(0)-manifest{return 0,0,ErrBatchCapacityAuthority}
 retained=data+manifest
 if retained>(^uint64(0)-2)/2{return 0,0,ErrBatchCapacityAuthority}
 return 2*retained+2,retained,nil
}

// A replay group publishes one pair at a time. Accumulate the worst-case
// final growth of previous pairs, not their already removed private copies.
type replayPeakAccumulator struct{peak,retained uint64}
func(a *replayPeakAccumulator)add(data,manifest uint64)error{
 peak,retained,err:=replayPairPeak(data,manifest)
 if err!=nil{return err}
 return a.addOutstanding(peak,retained)
}
func(a *replayPeakAccumulator)addOutstanding(peak,growth uint64)error{
 if growth>peak||peak>^uint64(0)-a.retained{return ErrBatchCapacityAuthority}
 if n:=a.retained+peak;n>a.peak{a.peak=n}
 a.retained+=growth
 return nil
}

// ReplayGroupReservationBound covers the sequential publication peak
// followed by the bounded release, rather than simultaneous duplicate
// copies of every batch. No filesystem mutation or sizing guess.
func ReplayGroupReservationBound(g ReplayGroup)(uint64,error){
 batches,err:=planReplayGroup(g)
 if err!=nil{return 0,err}
 var a replayPeakAccumulator
 for _,b:=range batches{
  raw,err:=json.Marshal(b.manifest);if err!=nil{return 0,err}
  if err:=a.add(uint64(len(b.data)),uint64(len(raw)));err!=nil{return 0,err}
 }
 if uint64(maxCheckpointReleaseBytes)>^uint64(0)-a.retained{return 0,ErrBatchCapacityAuthority}
 if n:=a.retained+uint64(maxCheckpointReleaseBytes);n>a.peak{a.peak=n}
 return a.peak,nil
}

// ReplayGroupMembership computes the exact expected release membership from
// immutable preparation, without accessing the spool. Recovery may use it
// after the sender has already retired published data.
func ReplayGroupMembership(g ReplayGroup)([]ReleasedBatch,error){
	batches,err:=planReplayGroup(g)
	if err!=nil{return nil,err}
	out:=make([]ReleasedBatch,0,len(batches))
	for _,b:=range batches{
		raw,err:=json.Marshal(b.manifest)
		if err!=nil{return nil,err}
		sum:=sha256.Sum256(raw)
		m,err:=ReleasedBatchReference("batch-"+b.manifest.BatchID+".manifest.json",
			hex.EncodeToString(sum[:]),b.manifest.DataSHA256,b.manifest.RecordCount)
		if err!=nil{return nil,err}
		out=append(out,m)
	}
	return out,nil
}

// writeReplayArtifact preserves an exact existing private object, never
// overwriting it. A partially written temporary object is not authoritative.
func writeReplayArtifact(path string, raw []byte)error{
	info,err:=os.Lstat(path)
	if err==nil{
		if !info.Mode().IsRegular()||info.Size()!=int64(len(raw)){return errors.New("FI replay private artifact differs")}
		f,err:=os.Open(path)
		if err!=nil{return err}
		opened,err:=f.Stat()
		if err!=nil||!os.SameFile(info,opened){_ =f.Close();return errors.New("FI replay private object changed")}
		got,err:=io.ReadAll(io.LimitReader(f,int64(len(raw))+1))
		if err:=errors.Join(err,f.Close());err!=nil{return err}
		if !bytes.Equal(got,raw){return errors.New("FI replay private bytes differ")}
		return nil
	}
	if !errors.Is(err,os.ErrNotExist){return err}
	f,err:=os.CreateTemp(filepath.Dir(path),".replay-open-")
	if err!=nil{return err}
	defer os.Remove(f.Name())
	n,err:=f.Write(raw)
	if err!=nil||n!=len(raw){_ =f.Close();return errors.Join(err,io.ErrShortWrite)}
	if err:=errors.Join(f.Sync(),f.Close());err!=nil{return err}
	return durableRename(f.Name(),path)
}

// PublishReplayGroup uses the same producer-local independent ACL-preserving
// copy and verification boundary as ordinary publication. A retry before
// checkpoint release uses the identical filenames and content; no directory
// scan or random IDs. The caller must never replay an already released group
// (sender retirement can legitimately remove its published artifacts).
func PublishReplayGroup(ctx context.Context,g ReplayGroup)([]ReleasedBatch,error){
	p,ok:=currentPolicy()
	if !ok||p.ReleaseDirectory==""{return nil,errors.New("FI replay group has no independent producer policy")}
	limits,err:=ConfiguredReplayLimits()
	if err!=nil||limits!=g.Limits{return nil,errors.New("FI replay group policy differs from frozen preparation")}
	return publishReplayGroupAccounted(ctx,p.Directory,g,currentBatchCapacity())
}

func publishReplayGroup(ctx context.Context,dir string,g ReplayGroup)([]ReleasedBatch,error){
	return publishReplayGroupAccounted(ctx,dir,g,nil)
}

func publishReplayGroupAccounted(ctx context.Context,dir string,g ReplayGroup,capacity *BatchCapacityAuthority)([]ReleasedBatch,error){
	if ctx==nil{return nil,errors.New("FI replay group context missing")}
	if err:=ctx.Err();err!=nil{return nil,err}
	batches,err:=planReplayGroup(g)
	if err!=nil{return nil,err}
	return publishPlannedReplayGroup(ctx,dir,batches,capacity)
}

// A routed transaction reuses the exact immutable preflight plan rather
// than repeatedly serializing and hashing all source records.
func publishPlannedReplayGroup(ctx context.Context,dir string,batches []replayBatch,capacity *BatchCapacityAuthority)([]ReleasedBatch,error){
	if ctx==nil{return nil,ErrBatchCapacityAuthority}
	if err:=ctx.Err();err!=nil{return nil,err}
	physical,err:=PhysicalSpoolDir(dir)
	if err!=nil{return nil,err}
	work,err:=CollectorWorkDir(dir)
	if err!=nil{return nil,err}
	// Keep replay preparation separate from ordinary startup recovery.
	// Its owning durable source intent alone authorizes replay.
	work=filepath.Join(work,"replay")
	if err:=os.MkdirAll(work,0700);err!=nil{return nil,err}
	info,err:=os.Lstat(work)
	if err!=nil||!info.IsDir()||info.Mode()&os.ModeSymlink!=0{return nil,errors.New("FI replay work directory is not real")}
	members:=make([]ReleasedBatch,0,len(batches))
	for _,b:=range batches{
		if err:=ctx.Err();err!=nil{return nil,err}
		m:=b.manifest
		if err:=validateManifest(m);err!=nil{return nil,err}
		manifestBytes,err:=json.Marshal(m)
		if err!=nil{return nil,err}
		member,err:=publishReplayBatch(physical,work,b,manifestBytes,capacity)
		if err!=nil{return nil,err}
		members=append(members,member)
	}
	return members,nil
}

// replayBatchFootprint measures only the deterministic batch names. Existing
// bytes are already charged by the authority (including startup readback).
// Unreleased groups must remain exclusively owned by the source processor.
func replayBatchFootprint(physical,work string,m Manifest)(uint64,error){
 manifest:="batch-"+m.BatchID+".manifest.json"
 paths:=[]string{
  filepath.Join(work,m.DataFile),filepath.Join(work,manifest),
  filepath.Join(physical,m.DataFile),filepath.Join(physical,manifest),
  filepath.Join(physical,m.DataFile+".fi-publish-open"),
  filepath.Join(physical,manifest+".fi-publish-open"),
 }
 var used uint64
 for _,path:=range paths{
  info,err:=os.Lstat(path)
  if errors.Is(err,os.ErrNotExist){continue}
  if err!=nil{return 0,err}
  if !info.Mode().IsRegular()||info.Size()<0||uint64(info.Size())>^uint64(0)-used{return 0,ErrBatchCapacityAuthority}
  used+=uint64(info.Size())
 }
 return used,nil
}

// An unreleased deterministic batch can already be fully published after
// a previous processing attempt. Verify its exact final bytes without
// recreating private copies, reserving capacity or mutating the namespace.
// Incomplete publication still uses the existing recovery path.
func verifyCompletedReplayBatch(physical,work string,b replayBatch,manifestBytes []byte)(ReleasedBatch,bool,error){
 m:=b.manifest
 name:="batch-"+m.BatchID+".manifest.json"
 dataPath,manifestPath:=filepath.Join(physical,m.DataFile),filepath.Join(physical,name)
 for _,path:=range []string{filepath.Join(work,m.DataFile),filepath.Join(work,name),dataPath+".fi-publish-open",manifestPath+".fi-publish-open"}{
  if _,err:=os.Lstat(path);err==nil{return ReleasedBatch{},false,nil}else if !errors.Is(err,os.ErrNotExist){return ReleasedBatch{},false,err}
 }
 for _,path:=range []string{dataPath,manifestPath}{
  if _,err:=os.Lstat(path);errors.Is(err,os.ErrNotExist){return ReleasedBatch{},false,nil}else if err!=nil{return ReleasedBatch{},false,err}
 }
 sum:=sha256.Sum256(manifestBytes)
 digest:=hex.EncodeToString(sum[:])
 // Prove both files using read-only handles. Never create or repair them here.
 verify:=func(path string,want []byte)error{
  info,err:=os.Lstat(path)
  if err!=nil{return err}
  if !info.Mode().IsRegular()||info.Size()!=int64(len(want)){return errors.New("FI completed replay artifact size or type differs")}
  f,err:=os.Open(path)
  if err!=nil{return err}
  actual,err:=f.Stat()
  if err!=nil||!os.SameFile(info,actual){_ =f.Close();return errors.New("FI completed replay artifact identity changed")}
  h:=sha256.New()
  n,readErr:=io.Copy(h,io.LimitReader(f,int64(len(want))+1))
  if err:=errors.Join(readErr,f.Close());err!=nil{return err}
  expected:=sha256.Sum256(want)
  if n!=int64(len(want))||!bytes.Equal(h.Sum(nil),expected[:]){return errors.New("FI completed replay artifact digest differs")}
  return nil
 }
 if err:=verify(dataPath,b.data);err!=nil{return ReleasedBatch{},false,err}
 if err:=verify(manifestPath,manifestBytes);err!=nil{return ReleasedBatch{},false,err}
 member,err:=ReleasedBatchReference(manifestPath,digest,m.DataSHA256,m.RecordCount)
 return member,err==nil,err
}

// The private and published pair can coexist, but the published final
// and provisional names cannot. Startup inventory already charges every
// surviving object. Validate the size/namespace envelope before discounting
// those bytes. Contents are still verified by the publication transaction.
func replayMissingPairPeak(physical,work string,b replayBatch,manifestBytes []byte)(peak,growth,before uint64,err error){
 full,retained,err:=replayPairPeak(uint64(len(b.data)),uint64(len(manifestBytes)))
 if err!=nil{return 0,0,0,err}
 for _,artifact:=range []struct{name string;size uint64}{
  {b.manifest.DataFile,uint64(len(b.data))},
  {"batch-"+b.manifest.BatchID+".manifest.json",uint64(len(manifestBytes))},
 }{
  present:=func(path string,partial bool)(bool,uint64,error){
   i,e:=os.Lstat(path)
   if errors.Is(e,os.ErrNotExist){return false,0,nil}
   if e!=nil{return false,0,e}
   if !i.Mode().IsRegular()||i.Size()<0||uint64(i.Size())>artifact.size||!partial&&uint64(i.Size())!=artifact.size{return false,0,ErrBatchCapacityAuthority}
   return true,uint64(i.Size()),nil
  }
  _,private,e:=present(filepath.Join(work,artifact.name),false)
  if e!=nil{return 0,0,0,e}
  final,published,e:=present(filepath.Join(physical,artifact.name),false)
  if e!=nil{return 0,0,0,e}
  provisional,tmp,e:=present(filepath.Join(physical,artifact.name+".fi-publish-open"),true)
  if e!=nil{return 0,0,0,e}
  if final&&provisional{return 0,0,0,ErrBatchCapacityAuthority}
  before+=private+published+tmp
 }
 if before>full-2{return 0,0,0,ErrBatchCapacityAuthority}
 if retained>before{growth=retained-before}
 return full-before,growth,before,nil
}

func publishReplayBatch(physical,work string,b replayBatch,manifestBytes []byte,capacity *BatchCapacityAuthority)(member ReleasedBatch,err error){
 m:=b.manifest
 if prior,ok,e:=verifyCompletedReplayBatch(physical,work,b,manifestBytes);e!=nil{
  if capacity!=nil{return member,errors.Join(ErrBatchCapacityAuthority,e,capacity.Poison())}
  return member,e
 }else if ok{return prior,nil}
 if capacity!=nil{
  if len(manifestBytes)>maxAccountedManifestBytes{return member,ErrBatchCapacityAuthority}
  peak,_,before,e:=replayMissingPairPeak(physical,work,b,manifestBytes)
  if e!=nil{return member,errors.Join(ErrBatchCapacityAuthority,e,capacity.Poison())}
  finish,e:=capacity.Reserve(peak)
  if e!=nil{return member,e}
  if finish==nil{return member,errors.Join(ErrBatchCapacityAuthority,capacity.Poison())}
  defer func(){
   // A failed write may leave a randomly named private temporary file.
   // Never settle an uncertain footprint or refund an unknown allocation.
   if err!=nil{
    err=errors.Join(err,ErrBatchCapacityAuthority,capacity.Poison())
    return
   }
   after,e:=replayBatchFootprint(physical,work,m)
   if e!=nil{err=errors.Join(ErrBatchCapacityAuthority,e,capacity.Poison());return}
   var growth uint64
   // No unverified reclamation credit: an already accounted artifact
   // removed by recovery may leave conservative occupancy until readback.
   if after>before{growth=after-before}
   if growth>peak{err=errors.Join(ErrBatchCapacityAuthority,capacity.Poison());return}
   if e:=finish(growth);e!=nil{err=errors.Join(ErrBatchCapacityAuthority,e,capacity.Poison())}
  }()
 }
 dataPath:=filepath.Join(work,m.DataFile)
 manifestPath:=filepath.Join(work,"batch-"+m.BatchID+".manifest.json")
 if err:=writeReplayArtifact(dataPath,b.data);err!=nil{return member,err}
 if err:=writeReplayArtifact(manifestPath,manifestBytes);err!=nil{return member,err}
 _,published,digest,err:=publishIndependentPreparedPair(physical,dataPath,manifestPath,m)
 if err!=nil{return member,err}
 sum:=sha256.Sum256(manifestBytes)
 if digest!=hex.EncodeToString(sum[:]){return member,errors.New("FI replay manifest digest differs")}
 return ReleasedBatchReference(published,digest,m.DataSHA256,m.RecordCount)
}

func replayOutstandingPeak(dir string,g ReplayGroup)(uint64,error){
 batches,err:=planReplayGroup(g);if err!=nil{return 0,err}
 return plannedReplayOutstandingPeak(dir,batches)
}

func plannedReplayOutstandingPeak(dir string,batches []replayBatch)(uint64,error){
 physical,err:=PhysicalSpoolDir(dir);if err!=nil{return 0,err}
 work,err:=CollectorWorkDir(dir);if err!=nil{return 0,err}
 work=filepath.Join(work,"replay")
 var a replayPeakAccumulator
 for _,b:=range batches{
  raw,err:=json.Marshal(b.manifest);if err!=nil{return 0,err}
  _,done,err:=verifyCompletedReplayBatch(physical,work,b,raw);if err!=nil{return 0,err}
  if done{continue}
  peak,growth,_,err:=replayMissingPairPeak(physical,work,b,raw)
  if err!=nil{return 0,err}
  if err:=a.addOutstanding(peak,growth);err!=nil{return 0,err}
 }
 return a.peak,nil
}
