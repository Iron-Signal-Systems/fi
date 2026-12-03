//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
    "encoding/json"
    "fmt"
    "runtime/debug"
    "time"
)

// Durations ending in _ns are integer nanoseconds. Family/SQL/COPY durations
// are sums over concurrent jobs, not elapsed generation wall time.
// Snapshot only after the original source and five-family drain.
type c1GenerationPerformance struct {
    SourceBytes int64 `json:"source_bytes"`
    SourceParent map[string]int64 `json:"source_parent"`
    Families map[string]map[string]int64 `json:"families"`
    SQLPool map[string]int64 `json:"sql_pool"`
    SecurityCOPY map[string]int64 `json:"security_copy"`
    USNDispatch map[string]int64 `json:"usn_dispatch"`
    NTFSStages map[string]int64 `json:"ntfs_stages"`
    ServerBaselineCOPY map[string]int64 `json:"server_baseline_copy"`
    BFinalizeNS int64 `json:"b_finalize_ns"`
    PublicationNS int64 `json:"publication_ns"`
}

func (w *privateC1FiveSQL) generationPerformance() *c1GenerationPerformance {
    p:=&c1GenerationPerformance{
        SourceParent:map[string]int64{
            "rows":w.parentRows,"handoffs":w.parentHandoffs,"total_ns":int64(w.parentSQLWall),
            "begin_ns":int64(w.parentBeginWall),"copy_ns":int64(w.parentCopyWall),
            "commit_ns":int64(w.parentCommitWall),"commit_readiness_ns":int64(w.parentReadinessWall),
            "backpressure_waits":w.sourceBackpressureWaits,"backpressure_ns":int64(w.sourceBackpressureWall),
            "remaining_ack":int64(len(w.sourceOutstanding)),
        },
        Families:make(map[string]map[string]int64,privateP6FamilyCount),
    }
    for _,lane:=range w.lanes{
        lane.mu.Lock()
        p.Families[privateP6FamilyNames[lane.family]]=map[string]int64{
            "rows":lane.committed,"handoffs":lane.handoffs,"sql_ns":int64(lane.sqlWall),
            "parent_wait_ns":int64(lane.sourceParentWaitWall),"fk_lookup_ns":int64(lane.identityLookup),
            "projector_ns":int64(lane.projectionWall),"commit_ns":int64(lane.commitWall),
            "backpressure_waits":lane.backpressureWaits,"backpressure_ns":int64(lane.backpressureWaitWall),
            "remaining_ack":int64(len(lane.outstanding)),
        }
        if lane.family==privateP6File{
            p.NTFSStages=make(map[string]int64,len(lane.ntfsStages))
            for k,v:=range lane.ntfsStages{p.NTFSStages[k]=v}
            if !w.cloneOnly{
                p.NTFSStages["sql_job_max_rows"]=privateC1NativeFileJobRows
                p.NTFSStages["sql_job_max_bytes"]=privateC1NativeFileJobBytes
            }
        }
        if lane.family==privateP6Other{
            p.ServerBaselineCOPY=map[string]int64{
                "rows":lane.baselineCopyRows,"calls":lane.baselineCopyCalls,"copy_ns":int64(lane.baselineCopyWall),
                "max_rows":serverBaselineCopyMaxRows,"max_bytes":serverBaselineCopyMaxBytes,
            }
        }
        if lane.family==privateP6Security{
            s:=lane.securityCopies
            p.SecurityCOPY=map[string]int64{
                "events":s.Events,"scopes":s.Scopes,"fields":s.Fields,"batches":s.Batches,
                "event_copy_ns":int64(s.EventCopy),"scope_copy_ns":int64(s.ScopeCopy),"field_copy_ns":int64(s.FieldCopy),
                "child_prepare_ns":int64(s.ChildPrepare),"id_lookup_ns":int64(s.IDLookup),
                "source_ids_reused":s.SourceIDsReused,"field_max_rows":int64(s.FieldMaxRows),"field_max_bytes":s.FieldMaxBytes,
                "event_calls":int64(s.EventLatency.Calls),"scope_calls":int64(s.ScopeLatency.Calls),
                "field_calls":int64(s.FieldLatency.Calls),"field_call_max_ns":int64(s.FieldLatency.Max),
            }
            // Report the actual SQL admission profile separately from field
            // COPY limits. Clone replay retains its historical handoffs.
            if !w.cloneOnly{
                p.SecurityCOPY["sql_job_max_rows"]=privateC1NativeSecurityJobRows
                p.SecurityCOPY["sql_job_max_bytes"]=privateC1NativeSecurityJobBytes
            }
        }
        lane.mu.Unlock()
    }
    w.mu.Lock()
    defer w.mu.Unlock()
    p.SQLPool=map[string]int64{
        "workers_min":1,"workers_max":int64(w.maxWorkers),"workers_peak":int64(w.peakWorkers),
        "workers_current":int64(w.workerCount),"busy":int64(w.busyWorkers),
        "scale_ups":int64(w.scaleUps),"scale_downs":int64(w.scaleDowns),
        "security_sql_peak":int64(w.peakSecuritySQL),"jobs_completed":w.completedJobs,
    }
    p.USNDispatch=map[string]int64{
        "peak_outstanding":int64(w.usnPeakOutstanding),"committed_handoffs":w.usnCompleted,
        "file_dependency_wait_ns":int64(w.usnFileWaitWall),"sql_wait_ns":int64(w.usnSQLWaitWall),
        "volume_parallel_peak":int64(w.usnVolumeParallelPeak),
    }
    return p
}

func c1PerformanceRevision() string {
    if b,ok:=debug.ReadBuildInfo();ok{
        for _,s:=range b.Settings{
            if s.Key=="vcs.revision"&&len(s.Value)==40{return s.Value}
        }
    }
    return "NOT_OBSERVED"
}

// This is a structured observation, NOT an acceptance receipt. The existing
// independent telemetry collector will need read-only access to collect it.
func c1GenerationPerformanceJSON(r C1SoRLocalResult, extract, complete time.Duration, now time.Time)([]byte,error){
    if r.Performance==nil||!r.CanonicalAccepted||!r.IndependentlyVerified||
        r.PreviouslyAccepted||r.Records<=0||r.IngestElapsed<=0||complete<r.IngestElapsed||
        r.SourceID==""||r.GenerationID==""||r.ReceiptSHA256==""||now.IsZero(){
        return nil,fmt.Errorf("FI C1 telemetry: no complete measured acceptance")
    }
    return json.Marshal(map[string]interface{}{
        "version":"fi-c1-generation-performance/1","observed_at":now.UTC(),
        "revision":c1PerformanceRevision(),"source_id":r.SourceID,"generation_id":r.GenerationID,
        "receipt_sha256":r.ReceiptSHA256,"records":r.Records,"batches":r.Batches,"groups":r.Groups,
        "ingestion_ns":int64(r.IngestElapsed),"verified_cache_load_ns":int64(extract),
        "end_to_end_ns":int64(complete),"ingest_records_per_second":float64(r.Records)/r.IngestElapsed.Seconds(),
        "effective_records_per_second":float64(r.Records)/complete.Seconds(),
        "canonical_accepted":true,"independently_verified":true,"concurrent_time_sum":true,
        "performance":r.Performance,
    })
}

func emitC1GenerationPerformance(r C1SoRLocalResult,extract,complete time.Duration){
    b,err:=c1GenerationPerformanceJSON(r,extract,complete,time.Now())
    if err!=nil{
        fmt.Printf("FI C1 TELEMETRY GAP generation=%s reason=%q\n",r.GenerationID,err.Error())
        return
    }
    fmt.Printf("FI C1 TELEMETRY GENERATION %s\n",b)
}

func c1NTFSStageSnapshot(n *ntfsStageTimingCounters)map[string]int64{
    return map[string]int64{
        "source_validated":n.FileSourceValidated,"validation_reused":n.FileBulkValidationReused,
        "preparation_proof_reused":n.FilePreparedProofReused,
        "observations":n.Observations,"total_ns":int64(n.Total),"identity_ns":int64(n.Identity),
        "file_ns":int64(n.File),"metadata_ns":int64(n.Metadata),"hashes_ns":int64(n.Hashes),
        "prefix_ns":int64(n.Prefix),"reparse_ns":int64(n.Reparse),"streams_ns":int64(n.Streams),
        "security_ns":int64(n.Security),"sacl_ns":int64(n.SACL),"warnings_ns":int64(n.Warnings),
        "file_copy_calls":int64(n.FileCopyLatency.Calls),"file_copy_ns":int64(n.FileCopyLatency.Total),
        "metadata_copy_calls":int64(n.MetadataCopyLatency.Calls),"metadata_copy_ns":int64(n.MetadataCopyLatency.Total),
    }
}
