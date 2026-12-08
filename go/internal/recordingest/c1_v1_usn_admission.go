//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// FI v1: admission, not acceptance. Missing independent raw USN evidence
// must never leave a partially committed canonical generation.
package recordingest

import (
    "context"
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "errors"
    "io"
    "os"
    "sort"

    "github.com/Iron-Signal-Systems/fi/go/internal/generationrecorder"
    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
    "github.com/jackc/pgx/v5"
)

var errC1V1DependencyDeferred=errors.New("FI v1 READY: exact original USN evidence not yet available")
const c1V1MaxTriggers=1<<20
const c1V1DeferredPlanCache=64

type c1V1Interval struct{ scope,journal,start,next,digest string }
type c1V1Event struct{ identity records.NTFSObjectIdentity; usn string }
type c1V1Proof struct{
    headers int64
    expected int64
    events int64
    minCount,maxCount int64
    wrongVolume bool
    triggers map[c1V1Event]int64
}
type c1V1Demand struct{
    interval c1V1Interval
    volume records.VolumeIdentity
    identity records.NTFSObjectIdentity
    triggers []string
    counts map[string]int64
}
type c1V1Plan struct{
    demands []c1V1Demand
    local map[c1V1Interval]*c1V1Proof
    selectiveBytes int64
    triggers int
}

func c1V1SelectiveInterval(p usnSelectiveObservationPayload)c1V1Interval{
    return c1V1Interval{p.CaptureScopeID,p.JournalID,p.StartUSN,p.NextUSN,p.SourceBatchSHA256}
}
func c1V1ScanBatch(ctx context.Context,b PreparedBatch,fn func([]byte,string)error)error{
    before,err:=os.Lstat(b.DataPath)
    if err!=nil{return err}
    if !before.Mode().IsRegular()||(before.Mode().Perm()!=0600&&before.Mode().Perm()!=0640)||before.Size()!=b.Manifest.DataBytes{
        return errors.New("FI v1 admission: receiver cache inode or size changed")
    }
    file,err:=os.Open(b.DataPath)
    if err!=nil{return err}
    opened,e:=file.Stat()
    if e!=nil||!os.SameFile(before,opened){_ =file.Close();return errors.New("FI v1 admission: receiver cache identity changed")}
    digest:=sha256.New()
    scanned,e:=streamCanonicalSpoolBlocks(ctx,io.TeeReader(file,digest),privateHeaderFirstBlockBytes,privateHeaderFirstMaxRecordBytes,
        func(raw []byte,kind string,_ spoolDispatchFamily)error{return fn(raw,kind)})
    if e=errors.Join(e,file.Close());e!=nil{return e}
    if scanned.Records!=uint64(b.Manifest.RecordCount)||scanned.Bytes!=uint64(b.Manifest.DataBytes)||
        hex.EncodeToString(digest.Sum(nil))!=b.Manifest.DataSHA256{
        return errors.New("FI v1 admission: signed batch digest/count mismatch")
    }
    return nil
}
// A complete receipt-bound inventory proves there is no local raw USN
// evidence to reorder. Only that case can use external-only proof windows.
// Mixed or inconclusive inventories retain their existing local proof path.
func c1V1CanWindowAdmission(g *PreparedGeneration)bool{
    if len(g.Batches)==0||len(g.receiverUSNKindIndex)!=len(g.Batches){return false}
    selective:=false
    for _,entry:=range g.receiverUSNKindIndex{
        if !entry.Valid()||entry.Flags&(generationrecorder.ReceiverUSNKindUnknown|generationrecorder.ReceiverUSNKindRaw)!=0{return false}
        selective=selective||entry.Flags&generationrecorder.ReceiverUSNKindSelective!=0
    }
    return selective
}
func c1V1AdmissionWindowFull(p *c1V1Plan,nextBytes int64,nextTriggers int)bool{
    return len(p.demands)>=c1V1SelectiveMaxRows||
        nextBytes>c1V1SelectiveMaxBytes-p.selectiveBytes||
        nextTriggers>c1V1MaxTriggers-p.triggers
}
func c1V1ScanAdmission(ctx context.Context,g *PreparedGeneration)(*c1V1Plan,error){
    return c1V1ScanAdmissionWindows(ctx,g,nil)
}
func c1V1ScanAdmissionWindows(ctx context.Context,g *PreparedGeneration,flush func(*c1V1Plan)error)(*c1V1Plan,error){
    if flush!=nil&&!c1V1CanWindowAdmission(g){return nil,errors.New("FI v1 admission: external-only inventory required for proof windows")}
    p:=&c1V1Plan{local:make(map[c1V1Interval]*c1V1Proof)}
    var rawBatches []int
    // A complete receiver-side kind inventory can prove a batch has no
    // selective outcomes without opening its data again. Unknown, old and
    // noncanonical batches retain the original full scan and SHA check.
    for i,b:=range g.Batches{
        if len(g.receiverUSNKindIndex)==len(g.Batches){
            entry:=g.receiverUSNKindIndex[i]
            if entry.Valid()&&entry.Flags&generationrecorder.ReceiverUSNKindUnknown==0&&
                entry.Flags&generationrecorder.ReceiverUSNKindSelective==0{
                if entry.Flags&generationrecorder.ReceiverUSNKindRaw!=0{rawBatches=append(rawBatches,i)}
                continue
            }
        }
        hasRaw:=false
        err:=c1V1ScanBatch(ctx,b,func(raw []byte,kind string)error{
            if kind=="USNVolumeHeader"||kind=="USNVolumeChange"{
                if flush!=nil{return errors.New("FI v1 admission: raw evidence contradicts external-only receiver inventory")}
                hasRaw=true
            }
            if kind!="USNSelectiveObservation"{return nil}
            var rec spool.Record
            var v usnSelectiveObservationPayload
            if err:=json.Unmarshal(raw,&rec);err!=nil{return err}
            if err:=json.Unmarshal(rec.Payload,&v);err!=nil{return err}
            if err:=validateUSNSelectiveObservation(rec.ScopeID,v);err!=nil{return err}
            if c1V1AdmissionWindowFull(p,int64(len(raw)),len(v.TriggerUSNs)){
                if flush==nil||len(p.demands)==0{
                    return errors.New("FI v1 admission: selective dependency inventory exceeds bounded capacity")
                }
                if err:=flush(p);err!=nil{return err}
                p=&c1V1Plan{local:make(map[c1V1Interval]*c1V1Proof)}
                if c1V1AdmissionWindowFull(p,int64(len(raw)),len(v.TriggerUSNs)){
                    return errors.New("FI v1 admission: single selective observation exceeds proof window")
                }
            }
            p.selectiveBytes+=int64(len(raw))
            p.triggers+=len(v.TriggerUSNs)
            d:=c1V1Demand{interval:c1V1SelectiveInterval(v),volume:v.VolumeIdentity,identity:v.FileIdentity,counts:make(map[string]int64)}
            for _,usn:=range v.TriggerUSNs{d.counts[usn]++}
            for usn:=range d.counts{d.triggers=append(d.triggers,usn)}
            sort.Strings(d.triggers)
            p.demands=append(p.demands,d)
            proof:=p.local[d.interval]
            if proof==nil{proof=&c1V1Proof{triggers:make(map[c1V1Event]int64)};p.local[d.interval]=proof}
            for _,usn:=range d.triggers{proof.triggers[c1V1Event{d.identity,usn}]=0}
            return nil
        })
        if err!=nil{return nil,err}
        if hasRaw{rawBatches=append(rawBatches,i)}
    }
    if len(p.demands)==0{return p,nil}
    // Only mixed generations need a second scan, and only of batches
    // containing raw volume evidence. Retain just the requested trigger
    // keys, not all raw events or FileObservation payloads.
    volumes:=make(map[c1V1Interval]records.VolumeIdentity)
    for _,d:=range p.demands{
        if old,ok:=volumes[d.interval];ok&&old!=d.volume{return nil,errors.New("FI v1 admission: conflicting requested volume identity")}
        volumes[d.interval]=d.volume
    }
    for _,i:=range rawBatches{
        err:=c1V1ScanBatch(ctx,g.Batches[i],func(raw []byte,kind string)error{
            if kind!="USNVolumeHeader"&&kind!="USNVolumeChange"{return nil}
            var rec spool.Record
            if err:=json.Unmarshal(raw,&rec);err!=nil{return err}
            if kind=="USNVolumeHeader"{
                var h usnVolumeHeaderPayload
                if err:=json.Unmarshal(rec.Payload,&h);err!=nil{return err}
                key:=c1V1Interval{h.CaptureScopeID,h.JournalID,h.StartUSN,h.NextUSN,h.SourceBatchSHA256}
                q:=p.local[key];if q==nil{return nil}
                if err:=validateUSNVolumeHeader(rec.ScopeID,h);err!=nil{return err}
                q.headers++;q.expected=int64(h.SourceRecordCount)
                if h.VolumeIdentity!=volumes[key]{q.wrongVolume=true}
                return nil
            }
            var v usnVolumeChangePayload
            if err:=json.Unmarshal(rec.Payload,&v);err!=nil{return err}
            key:=c1V1Interval{v.CaptureScopeID,v.JournalID,v.StartUSN,v.NextUSN,v.SourceBatchSHA256}
            q:=p.local[key];if q==nil{return nil}
            if err:=validateUSNVolumeChange(rec.ScopeID,v);err!=nil{return err}
            count:=int64(v.SourceRecordCount)
            if q.events==0||count<q.minCount{q.minCount=count}
            if q.events==0||count>q.maxCount{q.maxCount=count}
            q.events++
            event:=c1V1Event{v.Change.FileIdentity,v.Change.USN}
            if _,wanted:=q.triggers[event];wanted{q.triggers[event]++}
            return nil
        })
        if err!=nil{return nil,err}
    }
    return p,nil
}

// Read only accepted external source rows, never another generation's
// in-flight SQL. The same generation's raw evidence is proved from the
// authenticated signed cache above and is committed first by P6.
func c1V1AcceptedProof(ctx context.Context,tx pgx.Tx,source string,d c1V1Demand)(c1V1Proof,error){
    return c1V1AcceptedIntervalProof(ctx,tx,source,[]c1V1Demand{d})
}

// All demands in an interval share one header and one complete event count.
// Deduplicate requested File-ID/USN keys, not occurrences in original evidence.
func c1V1AcceptedIntervalProof(ctx context.Context,tx pgx.Tx,source string,demands []c1V1Demand)(c1V1Proof,error){
    return c1V1IntervalProofQueries(ctx,tx,source,demands,0)
}

// nativeBatchID is nonzero ONLY for ASA-1 under its exact batch owner.
// The historical generation query and native batch query share the same
// bounded occurrence matcher; neither re-decodes a source payload.
func c1V1IntervalProofQueries(ctx context.Context,tx pgx.Tx,source string,demands []c1V1Demand,nativeBatchID int64)(c1V1Proof,error){
    q:=c1V1Proof{triggers:make(map[c1V1Event]int64)}
    if len(demands)==0{return q,errors.New("FI v1 admission: empty interval demand")}
    d:=demands[0]
    k:=d.interval
    // SQL numeric equality previously canonicalized decimal spellings.
    // Preserve that behavior when matching exact keys in Go.
    normalized:=make(map[c1V1Event]c1V1Event)
    wanted:=make(map[c1V1Event]int64)
    for _,demand:=range demands{
        if demand.interval!=k||demand.volume!=d.volume{return q,errors.New("FI v1 admission: conflicting interval proof demand")}
        frn,err:=canonicalNTFSIdentityNumber(demand.identity.FileReferenceNumber);if err!=nil{return q,err}
        seq,err:=canonicalNTFSIdentityNumber(demand.identity.SequenceNumber);if err!=nil{return q,err}
        identity:=demand.identity
        identity.FileReferenceNumber=frn
        identity.SequenceNumber=seq
        for _,u:=range demand.triggers{
            key:=c1V1Event{demand.identity,u}
            if _,exists:=normalized[key];exists{continue}
            usn,err:=canonicalNTFSIdentityNumber(u);if err!=nil{return q,err}
            canonical:=c1V1Event{identity,usn}
            normalized[key]=canonical
            wanted[canonical]=0
            if len(normalized)>c1V1MaxTriggers{return q,errors.New("FI v1 admission: trigger proof exceeds bounded capacity")}
        }
    }
    sha,err:=hex.DecodeString(k.digest);if err!=nil{return q,err}
    headerSQL:=`
SELECT count(*),coalesce(max(h.source_record_count),0)::bigint,
 NOT coalesce(bool_and(v.source_id=$1 AND v.identity_method_version=$7 AND v.volume_guid=$8 AND v.volume_serial=$9::text::numeric),true)
FROM fi.usn_volume_header h
JOIN fi.ntfs_volume v USING(ntfs_volume_id)
JOIN fi.source_record sr ON sr.source_record_id=h.source_record_id
JOIN fi.source_batch sb USING(source_batch_id)
JOIN fi.recorded_generation g USING(recorded_generation_id)
WHERE h.source_id=$1 AND g.source_id=$1 AND h.capture_scope_id=$2
 AND sr.record_kind='USNVolumeHeader' AND sr.scope_id=$2
 AND h.journal_id=$3::text::numeric AND h.start_usn=$4::text::numeric AND h.next_usn=$5::text::numeric AND h.source_batch_sha256=$6
 AND (SELECT count(*) FROM fi.ingest_journal j WHERE j.source_id=g.source_id AND j.generation_id=g.generation_id AND j.outcome='Accepted')=1
 AND EXISTS(SELECT 1 FROM fi.ingest_journal j WHERE j.source_id=g.source_id AND j.generation_id=g.generation_id
  AND j.outcome='Accepted' AND j.transfer_sha256=g.transfer_sha256 AND j.records_committed=g.record_count)
`
    headerArgs:=[]any{source,k.scope,k.journal,k.start,k.next,sha,d.volume.MethodVersion,d.volume.VolumeGUID,d.volume.VolumeSerial}
    if nativeBatchID>0{headerSQL=asa1USNHeaderProofSQL;headerArgs=append(headerArgs,nativeBatchID)}
    err=tx.QueryRow(ctx,headerSQL,headerArgs...).Scan(&q.headers,&q.expected,&q.wrongVolume)
    if err!=nil{return q,err}
    // Read one exact interval once. SQL proves original provenance and
    // Accepted journal identity; Go performs the linear occurrence match.
    // No JSON request conversion or cardinality-dependent claims/event join.
    eventSQL:=`
WITH interval_events AS MATERIALIZED (
 SELECT c.source_record_count,c.usn,c.file_identity_method,c.file_reference_number,c.file_sequence_number,
        g.recorded_generation_id
 FROM fi.usn_volume_change c
 CROSS JOIN LATERAL (
  SELECT sr.source_batch_id FROM fi.source_record sr
  WHERE sr.source_record_id=c.source_record_id AND sr.record_kind='USNVolumeChange' AND sr.scope_id=$2 OFFSET 0
 ) sr
 CROSS JOIN LATERAL (
  SELECT sb.recorded_generation_id FROM fi.source_batch sb
  WHERE sb.source_batch_id=sr.source_batch_id OFFSET 0
 ) sb
 CROSS JOIN LATERAL (
  SELECT g.recorded_generation_id FROM fi.recorded_generation g
  WHERE g.recorded_generation_id=sb.recorded_generation_id AND g.source_id=$1 OFFSET 0
 ) g
 WHERE c.source_id=$1 AND c.capture_scope_id=$2
 AND c.journal_id=$3::text::numeric AND c.start_usn=$4::text::numeric AND c.next_usn=$5::text::numeric AND c.source_batch_sha256=$6
), accepted_origins AS MATERIALIZED (
 SELECT g.recorded_generation_id
 FROM (SELECT DISTINCT recorded_generation_id FROM interval_events) needed
 JOIN fi.recorded_generation g USING(recorded_generation_id)
 JOIN fi.ingest_journal j ON j.source_id=g.source_id AND j.generation_id=g.generation_id
   AND j.outcome='Accepted'
 GROUP BY g.recorded_generation_id,g.transfer_sha256,g.record_count
 HAVING count(*)=1 AND count(*) FILTER (
   WHERE j.transfer_sha256=g.transfer_sha256 AND j.records_committed=g.record_count
 )=1
)
SELECT e.source_record_count::bigint,e.file_identity_method,e.file_reference_number::text,
       e.file_sequence_number::text,e.usn::text
FROM interval_events e JOIN accepted_origins a USING(recorded_generation_id)
`
    eventArgs:=[]any{source,k.scope,k.journal,k.start,k.next,sha}
    if nativeBatchID>0{eventSQL=asa1USNEventProofSQL;eventArgs=append(eventArgs,nativeBatchID)}
    rows,err:=tx.Query(ctx,eventSQL,eventArgs...)
    if err!=nil{return q,err}
    defer rows.Close()
    for rows.Next(){
        var count int64
        var event c1V1Event
        if err:=rows.Scan(&count,&event.identity.MethodVersion,&event.identity.FileReferenceNumber,&event.identity.SequenceNumber,&event.usn);err!=nil{return q,err}
        if q.events==0||count<q.minCount{q.minCount=count}
        if q.events==0||count>q.maxCount{q.maxCount=count}
        q.events++
        if _,ok:=wanted[event];ok{wanted[event]++}
    }
    if err:=rows.Err();err!=nil{return q,err}
    for key,canonical:=range normalized{q.triggers[key]=wanted[canonical]}
    return q,nil
}

// A complete interval with a missing claimed trigger is an integrity
// failure, not a transient dependency. A genuinely incomplete interval
// remains READY without any ledger mutation.
func c1V1Decide(d c1V1Demand,a,l c1V1Proof)(bool,bool,error){
    if a.wrongVolume||l.wrongVolume||a.headers+l.headers>1{
        return false,false,errors.New("FI v1 admission: ambiguous or conflicting original volume header")
    }
    if a.headers+l.headers==0{return false,false,nil}
    expected:=a.expected
    if l.headers==1{expected=l.expected}
    total:=a.events+l.events
    if total>expected||(a.events>0&&(a.minCount!=expected||a.maxCount!=expected))||
        (l.events>0&&(l.minCount!=expected||l.maxCount!=expected)){
        return false,false,errors.New("FI v1 admission: original interval record-count conflict")
    }
    local:=l.headers==1
    for u,n:=range d.counts{
        event:=c1V1Event{d.identity,u}
        if a.triggers[event]+l.triggers[event]<n{
            if total==expected{return false,false,errors.New("FI v1 admission: trigger absent from complete original interval")}
            return false,false,nil
        }
        if a.triggers[event]<n{local=true}
    }
    return true,local,nil
}

// All proof windows share the same read-only snapshot, and no ledger
// mutation can occur until the complete signed scan and every proof pass.
func c1V1ReadAdmissionPlan(ctx context.Context,tx pgx.Tx,source string,p *c1V1Plan)(bool,bool,error){
    local,ready:=false,true
    byInterval:=make(map[c1V1Interval][]c1V1Demand)
    var intervals []c1V1Interval
    for _,d:=range p.demands{
        if _,exists:=byInterval[d.interval];!exists{intervals=append(intervals,d.interval)}
        byInterval[d.interval]=append(byInterval[d.interval],d)
    }
    for _,interval:=range intervals{
        demands:=byInterval[interval]
        a,err:=c1V1AcceptedIntervalProof(ctx,tx,source,demands);if err!=nil{return false,false,err}
        for _,d:=range demands{
            ok,usesLocal,err:=c1V1Decide(d,a,*p.local[d.interval]);if err!=nil{return false,false,err}
            ready=ready&&ok;local=local||usesLocal
        }
    }
    return local,ready,nil
}
// Bound aggregate retained plans by the same three dimensions as one
// admission window. This is a cache policy only, never an admission limit.
// Caller holds the READY owner's mutex.
func c1V1CanCacheDeferredPlan(cache map[c1ReadyGenerationKey]*c1V1Plan,p *c1V1Plan)bool{
    if p==nil||len(cache)>=c1V1DeferredPlanCache{return false}
    rows,bytes,triggers:=len(p.demands),p.selectiveBytes,p.triggers
    for _,v:=range cache{
        if v==nil{return false}
        rows+=len(v.demands)
        bytes+=v.selectiveBytes
        triggers+=v.triggers
    }
    return rows<=c1V1SelectiveMaxRows&&bytes<=c1V1SelectiveMaxBytes&&triggers<=c1V1MaxTriggers
}

func c1V1CheckAdmission(ctx context.Context,c C1SoRLocalConfig,g *PreparedGeneration)(bool,error){
    owner,_:=ctx.Value(c1ReadyOwnerContextKey{}).(*c1ReadyOwner)
    key:=c1ReadyGenerationKey{source:c.SourceID,generation:g.ReceiptSHA256}
    var p *c1V1Plan
    if owner!=nil{owner.mu.Lock();p=owner.deferredPlans[key];owner.mu.Unlock()}
    var tx pgx.Tx
    var release func(bool)
    defer func(){
        if tx!=nil{_ =tx.Rollback(context.Background())}
        if release!=nil{release(false)}
    }()
    local,ready:=false,true
    readPlan:=func(plan *c1V1Plan)error{
        if len(plan.demands)==0{return nil}
        if tx==nil{
            conn,done,err:=leaseC1ControlSQL(ctx,c.WorkerDSN,false)
            if err!=nil{return err}
            release=done
            tx,err=conn.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.RepeatableRead,AccessMode:pgx.ReadOnly})
            if err!=nil{return err}
        }
        usesLocal,ok,err:=c1V1ReadAdmissionPlan(ctx,tx,c.SourceID,plan)
        if err!=nil{return err}
        local=local||usesLocal;ready=ready&&ok
        return nil
    }
    windowed:=false
    var err error
    if p==nil{
        if c1V1CanWindowAdmission(g){
            p,err=c1V1ScanAdmissionWindows(ctx,g,func(plan *c1V1Plan)error{
                windowed=true
                return readPlan(plan)
            })
        }else{p,err=c1V1ScanAdmission(ctx,g)}
        if err!=nil{return false,err}
    }
    if err=readPlan(p);err!=nil{return false,err}
    if tx!=nil{
        if err=tx.Commit(ctx);err!=nil{return false,err}
        release(true)
    }
    // A truncated window is never cached as a complete generation plan.
    // The original single-window deferred cache remains unchanged.
    if owner!=nil{
        owner.mu.Lock()
        if ready||windowed{delete(owner.deferredPlans,key)}else{
            // A cache miss only repeats the authenticated admission scan.
            // Never retain multiple full proof windows under a trigger-only
            // budget: a few very large selective payloads can exhaust memory.
            delete(owner.deferredPlans,key)
            if c1V1CanCacheDeferredPlan(owner.deferredPlans,p){
                if owner.deferredPlans==nil{owner.deferredPlans=make(map[c1ReadyGenerationKey]*c1V1Plan)}
                owner.deferredPlans[key]=p
            }
        }
        owner.mu.Unlock()
    }
    if !ready{return false,errC1V1DependencyDeferred}
    return local,nil
}
